package runner

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"
)

type UserDefinedScannerConfig struct {
	ID        string
	Command   string
	Env       []string
	SecretEnv []string
	Targets   []string
}

func NewUserDefinedScanner(config UserDefinedScannerConfig) ScannerAdapter {
	targets := make(map[string]bool, len(config.Targets))
	for _, target := range config.Targets {
		targets[target] = true
	}
	return userDefinedScannerAdapter{config: config, targets: targets}
}

type userDefinedScannerAdapter struct {
	config  UserDefinedScannerConfig
	targets map[string]bool
}

func (adapter userDefinedScannerAdapter) ID() string { return adapter.config.ID }

func (adapter userDefinedScannerAdapter) Requirements(_ map[string]string) []EnvRequirement {
	names := userDefinedScannerEnvNames(adapter.config)
	requirements := make([]EnvRequirement, 0, len(names))
	for _, name := range names {
		requirements = append(requirements, EnvRequirement{EnvVar: name, Reason: adapter.config.ID + " scanner"})
	}
	return requirements
}

func (adapter userDefinedScannerAdapter) Info() ScannerInfo {
	return ScannerInfo{
		ID: adapter.config.ID, DisplayName: adapter.config.ID,
		RequiredEnv: userDefinedScannerEnvNames(adapter.config),
	}
}

func (adapter userDefinedScannerAdapter) InstallPlan() InstallPlan {
	return InstallPlan{ScannerID: adapter.config.ID, InstallUnsupportedReason: "user-defined scanner"}
}

func (adapter userDefinedScannerAdapter) SupportsTargetKind(kind string) bool {
	return adapter.targets[kind]
}

func (adapter userDefinedScannerAdapter) CommandBacked() bool { return true }

// unsafeWindowsShellTarget reports whether a target cannot be interpolated into
// a cmd.exe command line safely: %VAR% expands even inside double quotes, !VAR!
// does too when delayed expansion is enabled, and backslash does not escape "
// for cmd.exe, so a quote in a target could terminate the argument and inject
// host commands.
func unsafeWindowsShellTarget(target string) bool {
	return strings.ContainsAny(target, "%\"!")
}

func (adapter userDefinedScannerAdapter) Run(runner ExternalScannerRunner, target string, startedAt string) (ScannerResult, error) {
	shell := userDefinedScannerShell(runtime.GOOS, runner.SandboxMode)
	targetReplacement := shell.quote(target)
	usePositionalTarget := shell.command == "/bin/sh"
	if usePositionalTarget {
		targetReplacement = `"$1"`
	} else if unsafeWindowsShellTarget(target) {
		return ScannerResult{
			Status: "failed", StartedAt: startedAt, CompletedAt: time.Now().UTC().Format(time.RFC3339Nano),
			Error: fmt.Sprintf(`User-defined scanner %s cannot receive targets containing %%, !, or " on the Windows host shell; use a container sandbox or a target without those characters`, adapter.config.ID),
		}, nil
	}
	rendered := targetPlaceholderPattern.ReplaceAllStringFunc(adapter.config.Command, func(string) string {
		return targetReplacement
	})
	args := append(append([]string(nil), shell.args...), rendered)
	if usePositionalTarget {
		args = append(args, "clawscan-target", target)
	}
	fullCommand := append([]string{shell.command}, args...)
	timeout := runner.Timeout
	if timeout == 0 {
		timeout = 20 * time.Minute
	}
	// Never run with a target-derived working directory: it would hand the
	// scanner writable access to files next to the target (a writable bind
	// mount in a container). Host runs get a fresh isolated dir; container runs keep
	// "" so nothing is mounted and the container workdir is already isolated.
	cwd := ""
	if !containerSandbox(runner.SandboxMode) {
		isolated, err := os.MkdirTemp("", "clawscan-scanner-")
		if err != nil {
			return ScannerResult{
				Status: "failed", StartedAt: startedAt, CompletedAt: time.Now().UTC().Format(time.RFC3339Nano),
				Error: fmt.Sprintf("User-defined scanner %s could not create an isolated working directory: %v", adapter.config.ID, err),
			}, nil
		}
		defer os.RemoveAll(isolated)
		cwd = isolated
	}
	output, runErr := runner.CommandRunner.Run(shell.command, args, cwd, timeout)
	exitCode := gateEligibleExitCode(output.ExitCode)
	completedAt := time.Now().UTC().Format(time.RFC3339Nano)
	raw := strings.TrimSpace(output.Stdout)
	if runErr != nil {
		message := commandErrorForEnvNames(runErr, output.Stderr, runner.Env, adapter.config.SecretEnv)
		if json.Valid([]byte(raw)) {
			return ScannerResult{
				Status: commandScannerResultStatus(output, runErr), StartedAt: startedAt, CompletedAt: completedAt, Command: fullCommand,
				Error: message, ExitCode: exitCode, Raw: json.RawMessage(raw),
			}, nil
		}
		return ScannerResult{
			Status: "failed", StartedAt: startedAt, CompletedAt: completedAt, Command: fullCommand,
			Error: message, ExitCode: exitCode,
		}, nil
	}
	if !json.Valid([]byte(raw)) {
		return ScannerResult{
			Status: "failed", StartedAt: startedAt, CompletedAt: completedAt, Command: fullCommand,
			Error: fmt.Sprintf("User-defined scanner %s returned invalid JSON", adapter.config.ID), ExitCode: exitCode,
		}, nil
	}
	return ScannerResult{
		Status: "completed", StartedAt: startedAt, CompletedAt: completedAt, Command: fullCommand,
		ExitCode: exitCode, Raw: json.RawMessage(raw),
	}, nil
}

func userDefinedScannerEnvNames(config UserDefinedScannerConfig) []string {
	names := make([]string, 0, len(config.Env)+len(config.SecretEnv))
	seen := make(map[string]bool, cap(names))
	for _, name := range append(append([]string(nil), config.Env...), config.SecretEnv...) {
		if !seen[name] {
			names = append(names, name)
			seen[name] = true
		}
	}
	return names
}

func gateEligibleExitCode(exitCode *int) *int {
	if exitCode == nil || *exitCode < 0 || *exitCode > MaxGateExitCode {
		return nil
	}
	return exitCode
}

func userDefinedScannerShell(goos string, sandboxMode string) judgeShellSpec {
	if containerSandbox(sandboxMode) {
		return judgeShellForGOOS("linux")
	}
	return judgeShellForGOOS(goos)
}

var targetPlaceholderPattern = regexp.MustCompile(`\{\{\s*target\s*\}\}`)
