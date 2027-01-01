package runner

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSandboxRuntimeSelectionMatrix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX executable fixtures")
	}
	for _, docker := range []string{"missing", "running", "down"} {
		for _, apple := range []string{"missing", "running", "down"} {
			for _, mode := range []string{"", SandboxModeDocker, SandboxModeApple, SandboxModeOff} {
				t.Run(docker+"/"+apple+"/"+mode, func(t *testing.T) {
					bin := t.TempDir()
					log := filepath.Join(bin, "probes")
					t.Setenv("PATH", bin)
					t.Setenv("CLAWSCAN_TEST_PROBE_LOG", log)
					for command, state := range map[string]string{"docker": docker, "container": apple} {
						if state == "missing" {
							continue
						}
						status := "0"
						if state == "down" {
							status = "1"
						}
						script := "#!/bin/sh\nprintf '%s\\n' '" + command + " '\"$*\" >> \"$CLAWSCAN_TEST_PROBE_LOG\"\nexit " + status + "\n"
						if err := os.WriteFile(filepath.Join(bin, command), []byte(script), 0o700); err != nil {
							t.Fatal(err)
						}
					}
					host := &recordingCommandRunner{}
					selected := mode
					if selected == "" {
						selected = SandboxModeDocker
					}
					state, command, probe := docker, "docker", "info"
					if selected == SandboxModeApple {
						state, command, probe = apple, "container", "list"
					}
					runner, metadata, err := commandRunnerForOptions(Options{
						Sandbox: SandboxOptions{Mode: mode}, Judge: &JudgeOptions{Command: "inert"},
					}, RunContext{HostCommandRunner: host}, nil)
					wantError := selected != SandboxModeOff && state != "running"
					if (err != nil) != wantError || metadata.Mode != selected {
						t.Fatalf("mode=%s state=%s metadata=%+v error=%v", selected, state, metadata, err)
					}
					if wantError {
						if runner != nil || len(host.calls) != 0 || !strings.Contains(err.Error(), "no fallback") {
							t.Fatalf("unavailable runtime did not fail closed: runner=%v calls=%v err=%v", runner, host.calls, err)
						}
					} else {
						if _, err := runner.Run("inert", nil, "", 0); err != nil {
							t.Fatal(err)
						}
						want := command
						if selected == SandboxModeOff {
							want = "inert"
						}
						if len(host.calls) != 1 || host.calls[0].command != want {
							t.Fatalf("wrong execution path: %+v", host.calls)
						}
					}
					probes, _ := os.ReadFile(log)
					wantProbe := ""
					if selected != SandboxModeOff && state != "missing" {
						wantProbe = command + " " + probe + "\n"
					}
					if string(probes) != wantProbe {
						t.Fatalf("probed another runtime: got %q want %q", probes, wantProbe)
					}
				})
			}
		}
	}
}

func TestAppleSandboxResolutionAndOfflineResults(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, explicit := range []string{"", SandboxModeApple, SandboxModeDocker, SandboxModeOff} {
		resolved, err := resolveSandbox(Options{Sandbox: SandboxOptions{Mode: explicit}}, map[string]string{"CLAWSCAN_SANDBOX": "apple"})
		want := explicit
		if want == "" {
			want = SandboxModeApple
		}
		if err != nil || resolved.Mode != want {
			t.Fatalf("resolution=%+v err=%v", resolved, err)
		}
	}
	runner, metadata, err := commandRunnerForOptions(Options{Sandbox: SandboxOptions{Mode: SandboxModeApple}}, RunContext{}, nil)
	if err != nil || runner == nil || metadata.Image != DefaultSandboxImage || metadata.Network != "on" {
		t.Fatalf("offline results should not probe runtimes: metadata=%+v err=%v", metadata, err)
	}
	if userDefinedScannerShell("windows", SandboxModeApple).command != "/bin/sh" || judgeSandboxMode(SandboxModeApple) != "danger-full-access" {
		t.Fatal("Apple must use container shell and judge semantics")
	}
	if containerSandbox("unknown") || containerSandbox(SandboxModeOff) {
		t.Fatal("unknown/host modes must not imply isolation")
	}
}

func TestAppleSandboxArguments(t *testing.T) {
	target := filepath.Join(t.TempDir(), "skill with spaces")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	cache := t.TempDir()
	host := &recordingCommandRunner{}
	runner := sandboxCommandRunner{Mode: SandboxModeApple, Host: host, Image: "fixture:latest",
		Env:      map[string]string{"TOKEN": "fixture-secret", "UNRELATED": "not-forwarded", SandboxRunIDEnv: "test-run"},
		EnvNames: []string{"TOKEN"}, Mounts: []SandboxMount{{Path: cache, Write: true}},
	}
	if _, err := runner.Run("scanner", []string{target}, "", time.Second); err != nil {
		t.Fatal(err)
	}
	if len(host.calls) != 1 || host.calls[0].command != "container" {
		t.Fatalf("not Apple: %+v", host.calls)
	}
	args := host.calls[0].args
	if containsArg(args, "--network") || !containsArgPair(args, "-e", "TOKEN") || !containsArgPair(args, "--label", SandboxRunIDLabel+"=test-run") {
		t.Fatalf("unexpected arguments: %q", args)
	}
	for _, forbidden := range []string{"fixture-secret", "not-forwarded", "UNRELATED"} {
		if strings.Contains(strings.Join(args, " "), forbidden) {
			t.Fatal("credential values or unrelated environment leaked into argv")
		}
	}
	if !containsArgPair(args, "--mount", dockerMountSpec(target, true)) || !containsArgPair(args, "--mount", dockerMountSpec(cache, false)) {
		t.Fatalf("mount permissions lost: %q", args)
	}
	if !reflect.DeepEqual(args[len(args)-3:], []string{"fixture:latest", "scanner", target}) {
		t.Fatalf("command arguments changed: %q", args)
	}
}

func TestAppleSandboxRejectsAmbiguousMountsBeforeExecution(t *testing.T) {
	for _, path := range []string{"equals=path", "comma,path", "quote\"path", "line\npath", "carriage\rpath"} {
		t.Run(path, func(t *testing.T) {
			host := &recordingCommandRunner{}
			runner := sandboxCommandRunner{Mode: SandboxModeApple, Host: host, Mounts: []SandboxMount{{Path: filepath.Join(t.TempDir(), path)}}}
			output, err := runner.Run("inert", nil, "", 0)
			if err == nil || len(host.calls) != 0 || output.Started == nil || *output.Started {
				t.Fatalf("ambiguous mount reached execution: output=%+v err=%v calls=%v", output, err, host.calls)
			}
		})
	}
}

type appleStartFixture struct {
	started bool
}

func (fixture appleStartFixture) Run(_ string, _ []string, _ string, _ time.Duration) (CommandOutput, error) {
	return CommandOutput{Started: boolPointer(fixture.started)}, nil
}

func TestAppleClientStartIsNotPayloadStart(t *testing.T) {
	for _, started := range []bool{false, true} {
		runner := sandboxCommandRunner{Mode: SandboxModeApple, Host: appleStartFixture{started: started}}
		output, err := runner.RunContext(context.Background(), "inert", nil, "", 0)
		if err != nil || (started && output.Started != nil) || (!started && (output.Started == nil || *output.Started)) {
			t.Fatalf("client start promoted to payload start: %+v err=%v", output, err)
		}
	}
}

func TestParseArgsAcceptsAppleSandbox(t *testing.T) {
	opts, err := ParseArgs([]string{"./my-skill", "--scanner", "skillspector", "--sandbox", "apple"})
	if err != nil || opts.Sandbox.Mode != SandboxModeApple {
		t.Fatalf("Apple CLI selection: mode=%q err=%v", opts.Sandbox.Mode, err)
	}
}

func TestSandboxUnknownRuntimeNeverExecutes(t *testing.T) {
	host := &recordingCommandRunner{}
	runner := sandboxCommandRunner{Mode: "unknown", Host: host}
	output, err := runner.Run("inert", nil, "", 0)
	if err == nil || len(host.calls) != 0 || output.Started == nil || *output.Started {
		t.Fatalf("unknown runtime reached host: output=%+v err=%v", output, err)
	}
}

func TestAppleFileMountStagingDoesNotExposeSiblings(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "input.json")
	if err := os.WriteFile(target, []byte(`{"fixture":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parent, "private-sibling"), []byte("not exposed"), 0o600); err != nil {
		t.Fatal(err)
	}
	mounts, cleanup, err := stageAppleFileMounts([]string{dockerMountSpec(target, true)})
	defer cleanup()
	if err != nil || len(mounts) != 1 {
		t.Fatalf("mounts=%v err=%v", mounts, err)
	}
	parts := strings.Split(mounts[0], ",")
	staged := strings.TrimPrefix(parts[1], "source=")
	if staged == parent || parts[2] != "target="+parent || parts[3] != "readonly" {
		t.Fatal(mounts)
	}
	entries, err := os.ReadDir(staged)
	if err != nil || len(entries) != 1 || entries[0].Name() != "input.json" {
		t.Fatalf("staged siblings: %v err=%v", entries, err)
	}
	cleanup()
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Fatalf("staging not cleaned: %v", err)
	}
}
