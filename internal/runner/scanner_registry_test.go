package runner

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

type stubScannerAdapter struct {
	id              string
	requirements    []EnvRequirement
	info            ScannerInfo
	installPlan     InstallPlan
	supportsPlugins bool
	run             func(target string, startedAt string) (ScannerResult, error)
}

func (adapter stubScannerAdapter) ID() string {
	return adapter.id
}

func (adapter stubScannerAdapter) Requirements(env map[string]string) []EnvRequirement {
	return append([]EnvRequirement(nil), adapter.requirements...)
}

func (adapter stubScannerAdapter) Info() ScannerInfo {
	return adapter.info
}

func (adapter stubScannerAdapter) InstallPlan() InstallPlan {
	return adapter.installPlan
}

func (adapter stubScannerAdapter) SupportsTargetKind(kind string) bool {
	if kind == targetKindPlugin {
		return adapter.supportsPlugins
	}
	return true
}

func (adapter stubScannerAdapter) Run(_ ExternalScannerRunner, target string, startedAt string) (ScannerResult, error) {
	if adapter.run != nil {
		return adapter.run(target, startedAt)
	}
	return ScannerResult{
		Status:      "completed",
		StartedAt:   startedAt,
		CompletedAt: startedAt,
		Raw:         json.RawMessage(`{"ok":true}`),
	}, nil
}

func TestScannerRegistryReturnsSortedIDs(t *testing.T) {
	registry, err := NewScannerRegistry(
		stubScannerAdapter{id: "socket"},
		stubScannerAdapter{id: "aig"},
		stubScannerAdapter{id: "skillspector"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(registry.IDs(), ","); got != "aig,skillspector,socket" {
		t.Fatalf("ids = %q", got)
	}
}

func TestScannerRegistryRejectsDuplicateIDs(t *testing.T) {
	_, err := NewScannerRegistry(
		stubScannerAdapter{id: "skillspector"},
		stubScannerAdapter{id: "skillspector"},
	)
	if err == nil || err.Error() != "Duplicate scanner adapter id: skillspector" {
		t.Fatalf("err = %v", err)
	}
}

func TestScannerRegistryRejectsEmptyIDs(t *testing.T) {
	_, err := NewScannerRegistry(stubScannerAdapter{id: " "})
	if err == nil || err.Error() != "Scanner adapter id cannot be empty" {
		t.Fatalf("err = %v", err)
	}
}

func TestDefaultScannerRegistryContainsAllBuiltIns(t *testing.T) {
	want := "agentverus,aig,aig-mcp,cisco,relyable,skillspector,snyk,socket"
	if got := strings.Join(builtInScannerRegistry().IDs(), ","); got != want {
		t.Fatalf("ids = %q, want %q", got, want)
	}
}

func TestSkillSpectorModelSettingsReachDocker(t *testing.T) {
	env := map[string]string{
		"SKILLSPECTOR_MODEL":            "gpt-6.1-sol",
		"SKILLSPECTOR_REASONING_EFFORT": "medium",
		"SKILLSPECTOR_SERVICE_TIER":     "flex",
	}
	opts := Options{Scanners: []string{"skillspector"}}
	host := &recordingCommandRunner{}
	commandRunner := dockerCommandRunner{
		Host: host, Env: env, Image: DefaultSandboxImage,
		EnvNames: sandboxEnvNames(opts, env),
	}
	if _, err := commandRunner.Run("skillspector", []string{"scan", "fixture"}, "", 0); err != nil {
		t.Fatal(err)
	}
	if len(host.calls) != 1 || host.calls[0].command != "docker" {
		t.Fatalf("calls = %#v", host.calls)
	}
	for name := range env {
		if !containsArgPair(host.calls[0].args, "-e", name) {
			t.Fatalf("docker args missing env %q: %#v", name, host.calls[0].args)
		}
	}
	if got := sandboxEnvNames(opts, map[string]string{}); len(got) != 0 {
		t.Fatalf("unset optional env should not be forwarded: %#v", got)
	}
}

func TestScannerAdaptersDeclareTargetKindSupport(t *testing.T) {
	registry := builtInScannerRegistry()
	for _, id := range registry.IDs() {
		adapter, ok := registry.Adapter(id)
		if !ok {
			t.Fatalf("missing adapter for %s", id)
		}
		pluginOnly := id == aigMCPScannerID
		if got := adapter.SupportsTargetKind(targetKindSkill); got == pluginOnly {
			t.Fatalf("%s skill support = %v, want %v", id, got, !pluginOnly)
		}
		if got := adapter.SupportsTargetKind(targetKindURL); got == pluginOnly {
			t.Fatalf("%s url support = %v, want %v", id, got, !pluginOnly)
		}
		if got := adapter.SupportsTargetKind(targetKindTemplate); got != pluginOnly {
			t.Fatalf("%s template support = %v", id, got)
		}
		wantPlugin := pluginOnly || id == "skillspector" || id == "socket"
		if got := adapter.SupportsTargetKind(targetKindPlugin); got != wantPlugin {
			t.Fatalf("%s plugin support = %v, want %v", id, got, wantPlugin)
		}
	}
	if !scannerSupportsTargetKind("skillspector", targetKindPlugin) {
		t.Fatal("skillspector should support plugin targets")
	}
	if !scannerSupportsTargetKind("socket", targetKindPlugin) {
		t.Fatal("socket should support plugin targets")
	}
	if !scannerSupportsTargetKind("unknown-scanner", targetKindPlugin) {
		t.Fatal("unknown scanners should be permitted so the runner emits its own skipped result")
	}
}

func TestExternalScannerRunnerDispatchesThroughRegistry(t *testing.T) {
	wantErr := errors.New("adapter called")
	registry, err := NewScannerRegistry(stubScannerAdapter{
		id: "demo",
		run: func(target string, startedAt string) (ScannerResult, error) {
			if target != "/tmp/skill" {
				t.Fatalf("target = %q", target)
			}
			if startedAt != "2026-06-23T12:00:00Z" {
				t.Fatalf("startedAt = %q", startedAt)
			}
			return ScannerResult{}, wantErr
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = (ExternalScannerRunner{Registry: registry}).RunScanner("demo", "/tmp/skill", "2026-06-23T12:00:00Z")
	if !errors.Is(err, wantErr) {
		t.Fatalf("err = %v", err)
	}
}

func TestUserDefinedScannerPreservesValidJSONOnCommandFailure(t *testing.T) {
	adapter := NewUserDefinedScanner(UserDefinedScannerConfig{
		ID: "demo", Command: "demo {{target}}", Targets: []string{"skill"},
	})
	registry, err := NewScannerRegistry(adapter)
	if err != nil {
		t.Fatal(err)
	}
	exitCode := 2
	commandRunner := &recordingCommandRunner{
		stdout: `{"findings":["detected"]}`, stderr: "findings detected", err: errCommandFailed, exitCode: &exitCode,
	}
	result, err := (ExternalScannerRunner{
		Registry: registry, CommandRunner: commandRunner, Env: map[string]string{}, SandboxMode: SandboxModeOff,
	}).RunScanner("demo", t.TempDir(), "2026-07-21T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "completed" || string(result.Raw) != `{"findings":["detected"]}` {
		t.Fatalf("result = %#v", result)
	}
	if !strings.Contains(result.Error, "findings detected") {
		t.Fatalf("error = %q", result.Error)
	}
}

func TestUserDefinedScannerRejectsMissingOrInvalidJSON(t *testing.T) {
	for _, test := range []struct {
		name   string
		stdout string
	}{
		{name: "empty"},
		{name: "invalid", stdout: "not json"},
	} {
		t.Run(test.name, func(t *testing.T) {
			adapter := NewUserDefinedScanner(UserDefinedScannerConfig{
				ID: "demo", Command: "demo {{target}}", Targets: []string{"skill"},
			})
			registry, err := NewScannerRegistry(adapter)
			if err != nil {
				t.Fatal(err)
			}
			result, err := (ExternalScannerRunner{
				Registry: registry, CommandRunner: &recordingCommandRunner{stdout: test.stdout},
				Env: map[string]string{}, SandboxMode: SandboxModeOff,
			}).RunScanner("demo", t.TempDir(), "2026-07-21T00:00:00Z")
			if err != nil {
				t.Fatal(err)
			}
			if result.Status != "failed" || len(result.Raw) != 0 || !strings.Contains(result.Error, "returned invalid JSON") {
				t.Fatalf("result = %#v", result)
			}
		})
	}
}

func TestUserDefinedScannerRecordsExitCode(t *testing.T) {
	exitCode := 2
	adapter := NewUserDefinedScanner(UserDefinedScannerConfig{
		ID: "demo", Command: "demo {{target}}", Targets: []string{"skill"},
	})
	registry, err := NewScannerRegistry(adapter)
	if err != nil {
		t.Fatal(err)
	}
	commandRunner := &recordingCommandRunner{stdout: `{}`, err: errCommandFailed, exitCode: &exitCode}
	result, err := (ExternalScannerRunner{
		Registry: registry, CommandRunner: commandRunner, Env: map[string]string{}, SandboxMode: SandboxModeOff,
	}).RunScanner("demo", t.TempDir(), "2026-07-21T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode == nil || *result.ExitCode != 2 {
		t.Fatalf("exit code = %#v", result.ExitCode)
	}
}

func TestUserDefinedScannerPreservesEvidenceWithoutGatingInfrastructureExitCodes(t *testing.T) {
	for _, exitCode := range []int{-1, 125, 126, 127, 137} {
		t.Run(fmt.Sprint(exitCode), func(t *testing.T) {
			adapter := NewUserDefinedScanner(UserDefinedScannerConfig{
				ID: "demo", Command: "demo {{target}}", Targets: []string{"skill"},
			})
			registry, err := NewScannerRegistry(adapter)
			if err != nil {
				t.Fatal(err)
			}
			commandRunner := &recordingCommandRunner{stdout: `{}`, err: errCommandFailed, exitCode: &exitCode}
			result, err := (ExternalScannerRunner{
				Registry: registry, CommandRunner: commandRunner, Env: map[string]string{}, SandboxMode: SandboxModeOff,
			}).RunScanner("demo", t.TempDir(), "2026-07-21T00:00:00Z")
			if err != nil {
				t.Fatal(err)
			}
			if result.Status != "failed" || result.ExitCode != nil || string(result.Raw) != `{}` {
				t.Fatalf("result = %#v", result)
			}
		})
	}
}

func TestUserDefinedScannerInterpolatesDollarTargetLiterally(t *testing.T) {
	adapter := NewUserDefinedScanner(UserDefinedScannerConfig{
		ID: "demo", Command: "demo {{target}}", Targets: []string{"skill"},
	})
	registry, err := NewScannerRegistry(adapter)
	if err != nil {
		t.Fatal(err)
	}
	commandRunner := &recordingCommandRunner{stdout: `{}`}
	target := filepath.Join(t.TempDir(), "skill-$USER")
	result, err := (ExternalScannerRunner{
		Registry: registry, CommandRunner: commandRunner, Env: map[string]string{}, SandboxMode: SandboxModeOff,
	}).RunScanner("demo", target, "2026-07-21T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "completed" {
		t.Fatalf("result = %#v", result)
	}
	if len(commandRunner.calls) != 1 {
		t.Fatalf("calls = %#v", commandRunner.calls)
	}
	args := commandRunner.calls[0].args
	if len(args) != 4 || !strings.Contains(args[1], `"$1"`) || strings.Contains(args[1], target) || args[3] != target {
		t.Fatalf("target was not passed as a separate shell argument: %#v", args)
	}
}

func TestUserDefinedScannerUsesContainerShellInDockerMode(t *testing.T) {
	dockerShell := userDefinedScannerShell("windows", SandboxModeDocker)
	if dockerShell.command != "/bin/sh" || strings.Join(dockerShell.args, " ") != "-c" {
		t.Fatalf("docker shell = %#v", dockerShell)
	}
	hostShell := userDefinedScannerShell("windows", SandboxModeOff)
	if hostShell.command != "cmd.exe" || strings.Join(hostShell.args, " ") != "/C" {
		t.Fatalf("host shell = %#v", hostShell)
	}
}

func TestScannerAdapterRequirementsFeedValidation(t *testing.T) {
	requirements := stubScannerAdapter{
		id: "demo",
		requirements: []EnvRequirement{
			{EnvVar: "DEMO_TOKEN", Reason: "scanner demo"},
		},
	}.Requirements(map[string]string{})
	if len(requirements) != 1 || requirements[0].EnvVar != "DEMO_TOKEN" {
		t.Fatalf("requirements = %#v", requirements)
	}
}

func TestDefaultScannerRegistryProvidesInstallPlans(t *testing.T) {
	registry := builtInScannerRegistry()
	for _, id := range registry.IDs() {
		adapter, ok := registry.Adapter(id)
		if !ok {
			t.Fatalf("missing adapter for %s", id)
		}
		plan := adapter.InstallPlan()
		if plan.ScannerID != id {
			t.Fatalf("%s install plan scanner id = %q", id, plan.ScannerID)
		}
		if strings.TrimSpace(plan.Name) == "" {
			t.Fatalf("%s install plan missing name", id)
		}
	}
}

func TestDefaultScannerRegistryProvidesCatalogInfo(t *testing.T) {
	registry := builtInScannerRegistry()
	for _, id := range registry.IDs() {
		info, ok := registry.Info(id)
		if !ok {
			t.Fatalf("missing info for %s", id)
		}
		if info.ID != id {
			t.Fatalf("%s info id = %q", id, info.ID)
		}
		if strings.TrimSpace(info.DisplayName) == "" {
			t.Fatalf("%s info missing display name", id)
		}
		if strings.TrimSpace(info.Description) == "" {
			t.Fatalf("%s info missing description", id)
		}
		if strings.TrimSpace(info.RepositoryURL) == "" {
			t.Fatalf("%s info missing repository URL", id)
		}
	}

	skillspector, _ := registry.Info("skillspector")
	if got := strings.Join(skillspector.OptionalEnv, ","); got != "SKILLSPECTOR_PROVIDER,SKILLSPECTOR_MODEL,SKILLSPECTOR_REASONING_EFFORT,SKILLSPECTOR_TEMPERATURE,SKILLSPECTOR_SEED,SKILLSPECTOR_SERVICE_TIER,SKILLSPECTOR_MODEL_REGISTRY,SKILLSPECTOR_LOG_LEVEL,SKILLSPECTOR_SSL_VERIFY,NVIDIA_INFERENCE_KEY,OPENAI_API_KEY,OPENAI_BASE_URL,ANTHROPIC_API_KEY,ANTHROPIC_PROXY_ENDPOINT_URL,ANTHROPIC_PROXY_API_KEY,ANTHROPIC_PROXY_API_VERSION" {
		t.Fatalf("skillspector optional env = %q", got)
	}

	cisco, _ := registry.Info("cisco")
	if got := strings.Join(cisco.OptionalEnv, ","); got != "SKILL_SCANNER_LLM_API_KEY,SKILL_SCANNER_LLM_PROVIDER,SKILL_SCANNER_LLM_MODEL,SKILL_SCANNER_LLM_BASE_URL,SKILL_SCANNER_LLM_USER,SKILL_SCANNER_LLM_API_VERSION,SKILL_SCANNER_LLM_FORCE_JSON_OBJECT,SKILL_SCANNER_META_LLM_API_KEY,SKILL_SCANNER_META_LLM_MODEL,SKILL_SCANNER_META_LLM_BASE_URL,SKILL_SCANNER_META_LLM_API_VERSION,AWS_PROFILE,AWS_REGION,GOOGLE_APPLICATION_CREDENTIALS,VIRUSTOTAL_API_KEY,AI_DEFENSE_API_KEY,AI_DEFENSE_API_URL" {
		t.Fatalf("cisco optional env = %q", got)
	}

	socket, _ := registry.Info("socket")
	if got := strings.Join(socket.RequiredEnv, ","); got != "SOCKET_CLI_API_TOKEN" {
		t.Fatalf("socket required env = %q", got)
	}

	mcp, _ := registry.Info(aigMCPScannerID)
	if got := strings.Join(mcp.OptionalEnv, ","); got != "OPENAI_API_KEY,DEFAULT_MODEL,REASONING_EFFORT,AIG_SERVICE_TIER,DEFAULT_BASE_URL,DEFAULT_MODEL_CONTEXT_WINDOW,AIG_MCP_SCAN_ALLOW_HOST_EXEC" {
		t.Fatalf("aig-mcp optional env = %q", got)
	}

	aig, _ := registry.Info("aig")
	if got := strings.Join(aig.RequiredEnv, ","); got != "LLM_API_KEY" {
		t.Fatalf("aig required env = %q", got)
	}
	if got := strings.Join(aig.OptionalEnv, ","); got != "OPENAI_API_KEY,DEFAULT_MODEL,REASONING_EFFORT,AIG_SERVICE_TIER,DEFAULT_BASE_URL,DEFAULT_MODEL_CONTEXT_WINDOW,LOG_LEVEL" {
		t.Fatalf("aig optional env = %q", got)
	}
	if aig.InstallHint != "pip install aig-skill-scan" {
		t.Fatalf("aig install hint = %q", aig.InstallHint)
	}
	if !aig.Installable {
		t.Fatal("aig should be installable")
	}
}
