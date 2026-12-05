package profiles

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/openclaw/clawscan/internal/runner"
)

// Values rendered by the pinned ClawScan d5c03ade5570e18d656be01a176f4fab595b3def
// for the same profile and fixture. With staging off, the judge command and
// every prompt it renders must stay byte-identical.
const (
	pinnedJudgeCommandSHA256  = "a5d3f7e902b452ab4236a4aacd3d47fa90208912861524fe3f1334861af03b7c"
	pinnedFixturePromptSHA256 = "f22545f15ba50f9314364b5fffe4f092f0e344004dee17c58b1ff508c50a45af"
	pinFixtureSkillSpector    = `{"skill":{"name":"fixture"},"execution_successful":true,"issues":[{"id":"R01","severity":"HIGH","finding":"Reads \u4e2d\u6587 config \u00e9","location":{"file":"scripts/a.py","start_line":3},"code_snippet":"open('~/.ssh/id_rsa')  # 中文 é \ud83d\ude00"}],"analysis_completeness":{"status":"partial","is_complete":false,"limitations":["semantic analysis covered part of 3 files"]}}`
	pinFixtureAIG             = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"A.I.G"}},"results":[{"ruleId":"AIG-1","level":"warning","message":{"text":"Outbound request"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"scripts/a.py"},"region":{"startLine":3}}}]}]}]}`
)

func TestClawHubJudgeIsByteIdenticalToThePinWithStagingOff(t *testing.T) {
	for _, profile := range []string{"clawhub", "clawhub-aig"} {
		t.Run(profile, func(t *testing.T) {
			opts, err := ResolveArgs([]string{"./skill", "--profile", profile}, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			judge := opts.Judge
			if got := sha256.Sum256([]byte(judge.Command)); hex.EncodeToString(got[:]) != pinnedJudgeCommandSHA256 {
				t.Fatalf("judge command changed from the pin:\n%s", judge.Command)
			}
			artifact := runner.Artifact{
				Target:   runner.Target{Kind: "skill", ID: "fixture-skill"},
				Context:  json.RawMessage(`{"source":"publish","owner":"fixture"}`),
				Scanners: map[string]runner.ScannerResult{"skillspector": {Status: "partial", Error: "exit status 1: warning", Raw: json.RawMessage(pinFixtureSkillSpector)}, "aig": {Status: "completed", Raw: json.RawMessage(pinFixtureAIG)}},
			}
			prompt, err := runner.RenderPromptTemplate(string(judge.Files["clawhub/evidence-judge.md"]), artifact)
			if err != nil {
				t.Fatal(err)
			}
			if got := sha256.Sum256([]byte(prompt)); hex.EncodeToString(got[:]) != pinnedFixturePromptSHA256 {
				t.Fatalf("rendered single prompt changed from the pin")
			}
			// Only the app-server's own refusal point is enforced.
			if judge.InputLimit == nil || *judge.InputLimit != (runner.JudgeInputLimit{MaxChars: 1 << 20}) {
				t.Fatalf("input limit = %+v", judge.InputLimit)
			}
			// Staging stays off until a real-model qualification enables it.
			if judge.StagedReview != nil {
				t.Fatalf("clawhub staging is enabled: %+v", judge.StagedReview)
			}
			for _, path := range []string{"clawhub/evidence-review.md", "clawhub/evidence-review.schema.json", "clawhub/evidence-judge-staged.md"} {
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
	// The staged verdict command is the judge command plus the usage guard;
	// the single-prompt judge command is unchanged.
	if !strings.HasPrefix(staged.VerdictCommand, opts.Judge.Command+" > ") || !strings.Contains(staged.VerdictCommand, "codex-events.jsonl") || strings.Contains(opts.Judge.Command, "codex-events") {
		t.Fatalf("staged verdict command = %s", staged.VerdictCommand)
	}
	// Identical confinement: only the prompt and output schema differ.
	swapped := strings.NewReplacer(
		"evidence-review.schema.json", "evidence-judge.schema.json",
		"evidence-review.md", "evidence-judge.md",
	).Replace(staged.Command)
	if swapped != staged.VerdictCommand || swapped == staged.Command {
		t.Fatalf("review command differs from the staged verdict command beyond prompt and schema:\nreview:  %s\nverdict: %s", staged.Command, staged.VerdictCommand)
	}
	if staged.InputLimit == nil || *staged.InputLimit != (runner.JudgeInputLimit{MaxChars: 1_000_000, MaxEstimatedTokens: 200_000}) || !strings.HasSuffix(staged.VerdictNotes, "evidence-judge-staged.md") {
		t.Fatalf("staged limit = %+v, notes = %q", staged.InputLimit, staged.VerdictNotes)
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
		name    string
		command string
		judge   string
		want    string
	}{
		{name: "no_limit_dimension", judge: "      inputLimit: {maxChars: 0}\n", want: "must set a positive maxChars or maxEstimatedTokens"},
		{name: "staged_without_limit", judge: "      evidenceOnly: true\n" + staged, want: "requires evidenceOnly: true and an inputLimit"},
		{name: "staged_without_evidence_only", judge: "      inputLimit: {maxChars: 10}\n" + staged, want: "requires evidenceOnly: true and an inputLimit"},
		{name: "staged_without_prompt", judge: "      evidenceOnly: true\n      inputLimit: {maxChars: 10}\n      stagedReview:\n        outputSchema: review.schema.json\n", want: "must name its prompt and outputSchema"},
		{name: "staged_command_field", judge: "      evidenceOnly: true\n      inputLimit: {maxChars: 10}\n" + staged + "        command: review\n", want: "field command not found"},
		{name: "item_without_path", judge: "      evidenceOnly: true\n      inputLimit: {maxChars: 10}\n" + staged + "        items:\n          - scanner: skillspector\n", want: "need a scanner and a path"},
		{name: "floor_without_values", judge: "      evidenceOnly: true\n      inputLimit: {maxChars: 10}\n" + staged + "        items:\n          - scanner: skillspector\n            path: issues\n            fullWhen:\n              - path: severity\n", want: "fullWhen rules need a path and values"},
		{name: "judge_without_prompt_placeholder", command: "judge --output-schema {{ output_schema:judge.schema.json }}", judge: "      evidenceOnly: true\n      inputLimit: {maxChars: 10}\n" + staged, want: "exactly one {{ prompt:<path> }} and one {{ output_schema:<path> }}"},
		{name: "judge_with_two_prompts", command: "judge --output-schema {{ output_schema:judge.schema.json }} {{ prompt:a.md }} {{ prompt:b.md }}", judge: "      evidenceOnly: true\n      inputLimit: {maxChars: 10}\n" + staged, want: "exactly one {{ prompt:<path> }} and one {{ output_schema:<path> }}"},
		{name: "judge_with_two_schemas", command: "judge {{ output_schema:a.json }} {{ output_schema:b.json }} {{ prompt:judge.md }}", judge: "      evidenceOnly: true\n      inputLimit: {maxChars: 10}\n" + staged, want: "exactly one {{ prompt:<path> }} and one {{ output_schema:<path> }}"},
		{name: "staged_limit_without_dimension", judge: "      evidenceOnly: true\n      inputLimit: {maxChars: 10}\n" + staged + "        inputLimit: {maxChars: 0}\n", want: "stagedReview inputLimit must set"},
		{name: "context_share_over_ceiling", judge: "      evidenceOnly: true\n      inputLimit: {maxChars: 10}\n" + staged + "        maxSharedContextPercent: 30\n", want: "maxSharedContextPercent 25"},
		{name: "chunks_over_ceiling", judge: "      evidenceOnly: true\n      inputLimit: {maxChars: 10}\n" + staged + "        maxChunks: 9\n", want: "maxChunks 8"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			config := filepath.Join(dir, "config.yml")
			command := test.command
			if command == "" {
				command = "judge --output-schema {{ output_schema:judge.schema.json }} {{ prompt:judge.md }}"
			}
			writeFile(t, config, "version: 1\nprofiles:\n  review:\n    scanners: [skillspector]\n    judge:\n      command: "+command+"\n"+test.judge)
			_, err := ResolveArgs([]string{"./skill", "--config", config}, dir)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("err = %v, want %q", err, test.want)
			}
		})
	}
}

// The staged commands fail closed when Codex reports compaction-scale token
// usage and the events show a follow-up request, the only case in which Codex
// 0.164 compacts context mid-turn. The single-prompt judge command has no guard.
func TestStagedUsageGuardFailsClosedOnlyWhenCompactionWasPossible(t *testing.T) {
	dir := t.TempDir()
	config := writeClawHubStagingConfig(t, dir)
	opts, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "clawhub"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	usage := func(input, output int) string {
		return fmt.Sprintf(`{"type":"turn.completed","usage":{"input_tokens":%d,"cached_input_tokens":0,"cache_write_input_tokens":0,"output_tokens":%d,"reasoning_output_tokens":0}}`, input, output)
	}
	message := `{"type":"item.completed","item":{"id":"item_1","type":"agent_message","text":"{\"verdict\":\"benign\"}"}}`
	reasoning := `{"type":"item.completed","item":{"id":"item_0","type":"reasoning","text":"thinking"}}`
	toolCall := `{"type":"item.started","item":{"id":"item_2","type":"collab_tool_call","tool":"wait"}}`
	for _, test := range []struct {
		name       string
		command    string
		events     []string
		exit       int
		wantExit   int
		wantOutput bool
	}{
		{name: "under_bound", command: staged(opts).VerdictCommand, events: []string{reasoning, message, usage(180000, 20000)}, wantOutput: true},
		{name: "over_bound_single_request", command: staged(opts).VerdictCommand, events: []string{reasoning, message, usage(240000, 14800)}, wantOutput: true},
		{name: "over_bound_after_tool_call", command: staged(opts).VerdictCommand, events: []string{toolCall, message, usage(240000, 14800)}, wantExit: 1},
		{name: "over_bound_two_messages", command: staged(opts).Command, events: []string{message, message, usage(240000, 14800)}, wantExit: 1},
		{name: "tool_call_under_bound", command: staged(opts).Command, events: []string{toolCall, message, usage(120000, 1000)}, wantOutput: true},
		{name: "no_usage", command: staged(opts).VerdictCommand, events: []string{`{"type":"thread.started","thread_id":"t"}`}, wantExit: 1},
		{name: "codex_failed", command: staged(opts).VerdictCommand, events: []string{`{"type":"turn.failed"}`}, exit: 3, wantExit: 3, wantOutput: true},
		{name: "single_prompt_judge_unguarded", command: opts.Judge.Command, events: []string{toolCall, message, usage(240000, 14800)}, wantOutput: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			exit, outputPresent, stdout := runFakeCodexCommand(t, test.command, strings.Join(test.events, "\n"), test.exit)
			if exit != test.wantExit || outputPresent != test.wantOutput || !strings.Contains(stdout, test.events[len(test.events)-1]) {
				t.Fatalf("exit = %d (want %d), output present = %v, stdout = %q", exit, test.wantExit, outputPresent, stdout)
			}
		})
	}
}

func staged(opts runner.Options) runner.StagedReviewOptions {
	return *opts.Judge.StagedReview
}

// runFakeCodexCommand renders a ClawHub judge command and runs it with a fake
// codex that writes a verdict and prints the given JSONL events.
func runFakeCodexCommand(t *testing.T, command string, events string, codexExit int) (int, bool, string) {
	t.Helper()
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
	rendered := regexp.MustCompile(`\{\{\s*(\w+)(?::[^}]*)?\s*\}\}`).ReplaceAllStringFunc(command, func(match string) string {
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
	cmd := exec.Command("/bin/sh", "-c", rendered)
	cmd.Dir = workspace
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "OPENAI_BASE_URL=", "FAKE_EVENTS="+events, fmt.Sprintf("FAKE_EXIT=%d", codexExit))
	stdout, err := cmd.Output()
	exit := 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		exit = exitErr.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	_, statErr := os.Stat(output)
	return exit, statErr == nil, string(stdout)
}
