package profiles

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/openclaw/clawscan/internal/runner"
)

func TestClawHubJudgeDeclaresItsInputLimitWithStagingOff(t *testing.T) {
	for _, profile := range []string{"clawhub", "clawhub-aig"} {
		t.Run(profile, func(t *testing.T) {
			opts, err := ResolveArgs([]string{"./skill", "--profile", profile}, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			judge := opts.Judge
			if judge == nil || judge.InputLimit == nil || *judge.InputLimit != (runner.JudgeInputLimit{MaxChars: 1_000_000, MaxEstimatedTokens: 200_000}) {
				t.Fatalf("input limit = %+v", judge)
			}
			// The Codex app-server refuses more than 1<<20 characters per turn.
			if judge.InputLimit.MaxChars >= 1<<20 {
				t.Fatalf("maxChars %d leaves no margin under the app-server limit", judge.InputLimit.MaxChars)
			}
			// Staging stays off until a real-model qualification enables it.
			if judge.StagedReview != nil {
				t.Fatalf("clawhub staging is enabled: %+v", judge.StagedReview)
			}
			for _, path := range []string{"clawhub/evidence-review.md", "clawhub/evidence-review.schema.json"} {
				if len(judge.Files[path]) == 0 {
					t.Fatalf("missing embedded %s", path)
				}
			}
			var schema map[string]any
			if err := json.Unmarshal(judge.Files["clawhub/evidence-review.schema.json"], &schema); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(judge.Files["clawhub/evidence-review.md"]), "{{ review_evidence }}") {
				t.Fatal("review prompt does not render the chunk evidence")
			}
		})
	}
}

// writeClawHubStagingConfig writes a project config whose profile is the
// built-in clawhub profile with staging enabled.
func writeClawHubStagingConfig(t *testing.T, dir string) string {
	t.Helper()
	builtin, err := builtinFiles.ReadFile("clawhub/clawscan.yml")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(builtin), "        enabled: false\n", "        enabled: true\n", 1)
	if text == string(builtin) {
		t.Fatal("built-in profile has no stagedReview switch")
	}
	for _, name := range []string{"evidence-judge.md", "evidence-judge.schema.json", "evidence-review.md", "evidence-review.schema.json", "evidence-overview.md", "overview.schema.json"} {
		content, err := builtinFiles.ReadFile("clawhub/" + name)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, name), string(content))
	}
	config := filepath.Join(dir, "staged.yml")
	writeFile(t, config, text)
	return config
}

func TestEnabledStagingDerivesTheReviewCommandFromTheJudgeCommand(t *testing.T) {
	dir := t.TempDir()
	config := writeClawHubStagingConfig(t, dir)
	opts, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "clawhub"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	staged := opts.Judge.StagedReview
	if staged == nil {
		t.Fatal("enabled staging was not applied")
	}
	// Identical confinement: only the prompt and output schema differ.
	swapped := strings.NewReplacer(
		"evidence-review.schema.json", "evidence-judge.schema.json",
		"evidence-review.md", "evidence-judge.md",
	).Replace(staged.Command)
	if swapped != opts.Judge.Command || swapped == staged.Command {
		t.Fatalf("review command differs from the verdict command beyond prompt and schema:\nreview:  %s\nverdict: %s", staged.Command, opts.Judge.Command)
	}
	if staged.MaxChunks != 8 || staged.MaxItemsPerChunk != 400 || staged.MaxSharedContextPercent != 25 {
		t.Fatalf("limits = %+v", staged)
	}
	want := map[string]string{"skillspector": "severity", "aig": "level", "aig-mcp": "level"}
	for _, item := range staged.Items {
		if len(item.FullWhen) != 1 || item.FullWhen[0].Path != want[item.Scanner] || len(item.Manifest) == 0 || item.GroupBy == "" {
			t.Fatalf("item spec = %+v", item)
		}
		for _, key := range item.ShareKeys {
			if key == "code_snippet" || key == "snippet" {
				t.Fatalf("code excerpts must stay inline: %+v", item.ShareKeys)
			}
		}
	}
	if len(staged.Items) != len(want) {
		t.Fatalf("items = %+v", staged.Items)
	}
}

func TestJudgeOverrideDeclaresNoInputLimitOrStaging(t *testing.T) {
	opts, err := ResolveArgs([]string{"./skill", "--profile", "clawhub", "--judge", "cat {{ prompt:clawhub/prompt.md }}"}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if opts.Judge.InputLimit != nil || opts.Judge.StagedReview != nil {
		t.Fatalf("override judge = %+v", opts.Judge)
	}
}

func TestStagedReviewConfigIsValidated(t *testing.T) {
	staged := "      stagedReview:\n        enabled: true\n        prompt: review.md\n        outputSchema: review.schema.json\n"
	for _, test := range []struct {
		name  string
		judge string
		want  string
	}{
		{name: "no_limit_dimension", judge: "      inputLimit: {maxChars: 0}\n", want: "must set a positive maxChars or maxEstimatedTokens"},
		{name: "staged_without_limit", judge: "      evidenceOnly: true\n" + staged, want: "requires evidenceOnly: true and an inputLimit"},
		{name: "staged_without_evidence_only", judge: "      inputLimit: {maxChars: 10}\n" + staged, want: "requires evidenceOnly: true and an inputLimit"},
		{name: "staged_without_prompt", judge: "      evidenceOnly: true\n      inputLimit: {maxChars: 10}\n      stagedReview:\n        outputSchema: review.schema.json\n", want: "must name its prompt and outputSchema"},
		{name: "staged_command_field", judge: "      evidenceOnly: true\n      inputLimit: {maxChars: 10}\n" + staged + "        command: review\n", want: "field command not found"},
		{name: "item_without_path", judge: "      evidenceOnly: true\n      inputLimit: {maxChars: 10}\n" + staged + "        items:\n          - scanner: skillspector\n", want: "need a scanner and a path"},
		{name: "floor_without_values", judge: "      evidenceOnly: true\n      inputLimit: {maxChars: 10}\n" + staged + "        items:\n          - scanner: skillspector\n            path: issues\n            fullWhen:\n              - path: severity\n", want: "fullWhen rules need a path and values"},
		{name: "context_share_over_ceiling", judge: "      evidenceOnly: true\n      inputLimit: {maxChars: 10}\n" + staged + "        maxSharedContextPercent: 30\n", want: "maxSharedContextPercent 25"},
		{name: "chunks_over_ceiling", judge: "      evidenceOnly: true\n      inputLimit: {maxChars: 10}\n" + staged + "        maxChunks: 9\n", want: "maxChunks 8"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			config := filepath.Join(dir, "config.yml")
			writeFile(t, config, "version: 1\nprofiles:\n  review:\n    scanners: [skillspector]\n    judge:\n      command: judge --output-schema {{ output_schema:judge.schema.json }} {{ prompt:judge.md }}\n"+test.judge)
			_, err := ResolveArgs([]string{"./skill", "--config", config}, dir)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("err = %v, want %q", err, test.want)
			}
		})
	}
}

// The ClawHub judge command fails closed when Codex reports enough tokens to
// have compacted the evidence mid-turn (Codex 0.164 compacts at 90% of the
// 272,000-token window when the model makes a follow-up call).
func TestClawHubJudgeCommandFailsClosedOnCompactionScaleTokenUsage(t *testing.T) {
	opts, err := ResolveArgs([]string{"./skill", "--profile", "clawhub"}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name       string
		events     string
		exit       int
		wantExit   int
		wantOutput bool
	}{
		{name: "under_bound", events: `{"type":"turn.completed","usage":{"input_tokens":180000,"cached_input_tokens":0,"cache_write_input_tokens":0,"output_tokens":20000,"reasoning_output_tokens":15000}}`, wantExit: 0, wantOutput: true},
		{name: "at_bound", events: `{"type":"turn.completed","usage":{"input_tokens":230000,"cached_input_tokens":200000,"cache_write_input_tokens":0,"output_tokens":14800,"reasoning_output_tokens":9000}}`, wantExit: 75},
		{name: "no_usage", events: `{"type":"thread.started","thread_id":"t"}`, wantExit: 75},
		{name: "codex_failed", events: `{"type":"turn.failed"}`, exit: 3, wantExit: 3, wantOutput: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "bin")
			workspace := filepath.Join(dir, "workspace")
			for _, path := range []string{bin, workspace} {
				if err := os.MkdirAll(path, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			writeFile(t, filepath.Join(bin, "codex"), "#!/bin/sh\nout=''\nwhile [ $# -gt 0 ]; do [ \"$1\" = --output-last-message ] && out=$2; shift; done\ncat >/dev/null\nprintf '{\"verdict\":\"benign\"}' > \"$out\"\nprintf '%s\\n' \"$FAKE_EVENTS\"\nexit \"$FAKE_EXIT\"\n")
			if err := os.Chmod(filepath.Join(bin, "codex"), 0o755); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(workspace, "prompt.md"), "prompt")
			output := filepath.Join(workspace, "judge-output.json")
			quote := func(value string) string { return "'" + value + "'" }
			command := regexp.MustCompile(`\{\{\s*(\w+)(?::[^}]*)?\s*\}\}`).ReplaceAllStringFunc(opts.Judge.Command, func(match string) string {
				switch {
				case strings.Contains(match, "workspace"):
					return quote(workspace)
				case strings.Contains(match, "output_schema"):
					return quote(filepath.Join(workspace, "schema.json"))
				case strings.Contains(match, "output"):
					return quote(output)
				case strings.Contains(match, "prompt"):
					return quote(filepath.Join(workspace, "prompt.md"))
				}
				t.Fatalf("unexpected placeholder %s", match)
				return match
			})
			cmd := exec.Command("/bin/sh", "-c", command)
			cmd.Dir = workspace
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "OPENAI_BASE_URL=", "FAKE_EVENTS="+test.events, "FAKE_EXIT="+string(rune('0'+test.exit)))
			stdout, err := cmd.Output()
			exit := 0
			if exitErr, ok := err.(*exec.ExitError); ok {
				exit = exitErr.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			_, statErr := os.Stat(output)
			if exit != test.wantExit || (statErr == nil) != test.wantOutput || !strings.Contains(string(stdout), test.events) {
				t.Fatalf("exit = %d (want %d), output present = %v, stdout = %q", exit, test.wantExit, statErr == nil, stdout)
			}
		})
	}
}
