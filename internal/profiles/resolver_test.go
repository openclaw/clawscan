package profiles

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/openclaw/clawscan/internal/runner"
	"gopkg.in/yaml.v3"
)

const clawHubSandboxEnv = "OPENAI_API_KEY,CODEX_API_KEY,SKILLSPECTOR_PROVIDER,SKILLSPECTOR_MODEL,SKILLSPECTOR_REASONING_EFFORT,LLM_API_KEY,DEFAULT_MODEL,REASONING_EFFORT,DEFAULT_BASE_URL,OPENAI_BASE_URL,DECISIONS_API_KEY,DECISIONS_BASE_URL,DECISIONS_MODEL,DECISIONS_MAX_INPUT_CHARS,OVERVIEW_MODEL"

func TestResolveArgsUsesEmbeddedClawHubProfile(t *testing.T) {
	dir := t.TempDir()

	opts, err := ResolveArgs([]string{"./skill", "--profile", "clawhub"}, dir)
	if err != nil {
		t.Fatal(err)
	}

	if opts.Target != "./skill" {
		t.Fatalf("target = %q", opts.Target)
	}
	if opts.ConfigSource != "built-in" {
		t.Fatalf("config source = %q, want built-in", opts.ConfigSource)
	}
	if got := strings.Join(opts.Scanners, ","); got != "skillspector,aig" {
		t.Fatalf("scanners = %q", got)
	}
	if len(opts.GateRules) != 0 {
		t.Fatalf("embedded clawhub profile changed its existing gate contract: %#v", opts.GateRules)
	}
	if opts.Judge == nil {
		t.Fatal("expected embedded clawhub judge")
	}
	if !opts.Judge.EvidenceOnly || opts.Overview == nil || !opts.Overview.EvidenceOnly {
		t.Fatalf("clawhub judge and overview must be evidence-only: judge=%+v overview=%+v", opts.Judge, opts.Overview)
	}
	for name, command := range map[string]string{"judge": opts.Judge.Command, "overview": opts.Overview.Command} {
		want := []string{
			`[ -n "$CODEX_API_KEY" ] || export CODEX_API_KEY="$OPENAI_API_KEY"; codex exec`,
			"--sandbox read-only",
			"--disable shell_tool --disable unified_exec",
			"-c web_search=disabled",
			"--output-last-message {{ output }}",
		}
		if name == "judge" {
			want = append(want, "--model gpt-6.1-sol", "{{ output_schema:clawhub/evidence-judge.schema.json }}", "{{ prompt:clawhub/evidence-judge.md }}")
		} else {
			want = append(want, "{{ output_schema:clawhub/overview.schema.json }}", "{{ prompt:clawhub/evidence-overview.md }}")
		}
		for _, w := range want {
			if !strings.Contains(command, w) {
				t.Fatalf("%s command missing %q: %q", name, w, command)
			}
		}
		if strings.Contains(command, "judge_sandbox") || strings.Contains(command, "decisions") {
			t.Fatalf("%s command keeps a tool-capable or Decisions route: %q", name, command)
		}
	}
	// A --judge override is the general interface and keeps the full workspace.
	override, err := ResolveArgs([]string{"./skill", "--profile", "clawhub", "--judge", "cat {{ prompt:clawhub/prompt.md }}"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if override.Judge.EvidenceOnly || !override.Overview.EvidenceOnly {
		t.Fatalf("override judge=%+v overview=%+v", override.Judge, override.Overview)
	}
	for _, path := range []string{"clawhub/prompt.md", "clawhub/decisions.md", "clawhub/output.schema.json", "clawhub/overview.md", "clawhub/overview.schema.json"} {
		if len(opts.Judge.Files[path]) == 0 || len(opts.Overview.Files[path]) == 0 {
			t.Fatalf("expected embedded clawhub file %s", path)
		}
	}
	for _, path := range []string{"clawhub/output.schema.json", "clawhub/overview.schema.json"} {
		var schema map[string]any
		if err := json.Unmarshal(opts.Judge.Files[path], &schema); err != nil {
			t.Fatalf("%s is not JSON: %v", path, err)
		}
	}
	if got := strings.Join(opts.Sandbox.Env, ","); got != clawHubSandboxEnv {
		t.Fatalf("sandbox env = %q", got)
	}
}

func TestResolveArgsUsesEmbeddedClawHubAIGCandidateProfile(t *testing.T) {
	dir := t.TempDir()

	clawhub, err := ResolveArgs([]string{"./skill", "--profile", "clawhub"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := ResolveArgs([]string{"./skill", "--profile", "clawhub-aig"}, dir)
	if err != nil {
		t.Fatal(err)
	}

	if got := strings.Join(candidate.Scanners, ","); got != "skillspector,aig" {
		t.Fatalf("scanners = %q", got)
	}
	if len(candidate.GateRules) != 0 {
		t.Fatalf("embedded clawhub-aig profile changed its existing gate contract: %#v", candidate.GateRules)
	}
	if candidate.Judge == nil || clawhub.Judge == nil || candidate.Overview == nil || clawhub.Overview == nil {
		t.Fatal("missing embedded ClawHub judge or overview")
	}
	if candidate.Judge.Command != clawhub.Judge.Command {
		t.Fatalf("candidate judge command differs from clawhub:\n%s\n---\n%s", candidate.Judge.Command, clawhub.Judge.Command)
	}
	if candidate.Overview.Command != clawhub.Overview.Command {
		t.Fatalf("candidate overview command differs from clawhub:\n%s\n---\n%s", candidate.Overview.Command, clawhub.Overview.Command)
	}
	for _, path := range []string{"clawhub/decisions.md", "clawhub/output.schema.json", "clawhub/overview.md", "clawhub/overview.schema.json"} {
		if string(candidate.Judge.Files[path]) != string(clawhub.Judge.Files[path]) {
			t.Fatalf("candidate judge file %s differs from clawhub", path)
		}
	}
	if got := strings.Join(candidate.Sandbox.Env, ","); got != clawHubSandboxEnv {
		t.Fatalf("sandbox env = %q", got)
	}
}

// TestClawHubOverviewConfiguresCheapCodex runs the profile's overview command
// with a shell function standing in for codex and checks the model, effort,
// key alias, and optional OPENAI_BASE_URL provider routing.
func TestClawHubOverviewConfiguresCheapCodex(t *testing.T) {
	for _, profile := range []string{"clawhub", "clawhub-aig"} {
		t.Run(profile, func(t *testing.T) {
			opts, err := ResolveArgs([]string{"./skill", "--profile", profile}, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			command := strings.NewReplacer(
				"{{ workspace }}", "fixture-workspace",
				"{{ judge_sandbox }}", "read-only",
				"{{ output_schema:clawhub/overview.schema.json }}", "fixture-schema",
				"{{ output }}", "fixture-output",
				"{{ prompt:clawhub/evidence-overview.md }}", "/dev/null",
			).Replace(opts.Overview.Command)

			for _, test := range []struct {
				name      string
				env       []string
				key       string
				want      []string
				forbidden []string
			}{
				{
					name:      "openai default",
					env:       []string{"OPENAI_API_KEY=openai-marker", "CODEX_API_KEY=", "OVERVIEW_MODEL=", "OPENAI_BASE_URL="},
					key:       "openai-marker",
					want:      []string{"--model\x00gpt-6-luna\x00", "-c\x00model_reasoning_effort=low\x00", "--ignore-user-config\x00", "--output-schema\x00fixture-schema\x00"},
					forbidden: []string{"model_provider="},
				},
				{
					name: "routed through an OpenAI-compatible base URL",
					env:  []string{"OPENAI_API_KEY=openai-marker", "CODEX_API_KEY=codex-marker", "OVERVIEW_MODEL=openai/gpt-6-luna", "OPENAI_BASE_URL=https://router.example/v1"},
					key:  "codex-marker",
					want: []string{
						"--model\x00openai/gpt-6-luna\x00",
						"-c\x00model_provider=clawscan\x00",
						"-c\x00model_providers.clawscan.base_url=https://router.example/v1\x00",
						"-c\x00model_providers.clawscan.env_key=CODEX_API_KEY\x00",
						"-c\x00model_providers.clawscan.wire_api=responses\x00",
					},
				},
			} {
				t.Run(test.name, func(t *testing.T) {
					cmd := exec.Command("sh", "-c", `codex() { printf '%s\n' "$CODEX_API_KEY" "$@"; }; `+command)
					cmd.Env = append(os.Environ(), test.env...)
					output, err := cmd.Output()
					if err != nil {
						t.Fatal(err)
					}
					lines := strings.Split(strings.TrimSpace(string(output)), "\n")
					if lines[0] != test.key {
						t.Fatalf("CODEX_API_KEY = %q, want %q", lines[0], test.key)
					}
					args := strings.Join(lines[1:], "\x00") + "\x00"
					for _, want := range test.want {
						if !strings.Contains(args, want) {
							t.Fatalf("codex arguments missing %q: %#v", want, lines[1:])
						}
					}
					for _, forbidden := range test.forbidden {
						if strings.Contains(args, forbidden) {
							t.Fatalf("codex arguments contain %q: %#v", forbidden, lines[1:])
						}
					}
				})
			}
		})
	}
}

func TestResolveArgsOverviewOverrides(t *testing.T) {
	dir := t.TempDir()
	override, err := ResolveArgs([]string{"./skill", "--profile", "clawhub", "--overview", "summarize {{ output }}"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if override.Overview == nil || override.Overview.Command != "summarize {{ output }}" {
		t.Fatalf("overview = %#v", override.Overview)
	}
	disabled, err := ResolveArgs([]string{"./skill", "--profile", "clawhub", "--no-overview"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if disabled.Overview != nil || disabled.Judge == nil {
		t.Fatalf("--no-overview kept overview %#v or dropped judge %#v", disabled.Overview, disabled.Judge)
	}
	if _, err := ResolveArgs([]string{"./skill", "--profile", "clawhub", "--no-overview", "--overview", "x"}, dir); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("err = %v", err)
	}
	benchmark, err := ResolveBenchmarkRunSet("SkillTrustBench", []string{"--profile", "clawhub"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if benchmark.Options[0].Overview != nil {
		t.Fatalf("benchmark runs should skip the profile overview: %#v", benchmark.Options[0].Overview)
	}
}

func TestResolveArgsPassesExplicitRunContext(t *testing.T) {
	dir := t.TempDir()
	contextPath := filepath.Join(dir, "clawhub-context.json")
	writeFile(t, contextPath, `{"source":"vt-update"}`)

	opts, err := ResolveArgs([]string{
		"./skill",
		"--profile", "clawhub",
		"--context", contextPath,
	}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if opts.ContextPath != contextPath {
		t.Fatalf("context path = %q, want %q", opts.ContextPath, contextPath)
	}
}

func TestResolveArgsRejectsMissingExplicitSelection(t *testing.T) {
	dir := t.TempDir()

	for _, args := range [][]string{
		{},
		{"./skill"},
	} {
		_, err := ResolveArgs(args, dir)
		if err == nil {
			t.Fatalf("ResolveArgs(%v) succeeded", args)
		}
		if !strings.Contains(err.Error(), "Pass --scanner, --profile, or --config") {
			t.Fatalf("err = %v", err)
		}
	}
}

func TestResolveArgsTreatsScannerOnlyCommandAsAdHocWithoutDefaultJudge(t *testing.T) {
	dir := t.TempDir()

	opts, err := ResolveArgs([]string{"./skill", "--scanner", "agentverus"}, dir)
	if err != nil {
		t.Fatal(err)
	}

	if got := strings.Join(opts.Scanners, ","); got != "agentverus" {
		t.Fatalf("scanners = %q", got)
	}
	if opts.Profile != "" {
		t.Fatalf("profile = %q", opts.Profile)
	}
	if opts.Judge != nil {
		t.Fatalf("judge = %#v", opts.Judge)
	}
}

func TestResolveArgsFlagsOnlyRunIgnoresAncestorConfig(t *testing.T) {
	parent := t.TempDir()
	writeFile(t, filepath.Join(parent, ".clawscan.yml"), `version: 1
profiles:
  custom:
    scanners:
      - socket
`)
	dir := filepath.Join(parent, "child")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	opts, err := ResolveArgs([]string{"./skill", "--scanner", "agentverus"}, dir)
	if err != nil {
		t.Fatal(err)
	}

	if got := strings.Join(opts.Scanners, ","); got != "agentverus" {
		t.Fatalf("scanners = %q", got)
	}
	if opts.ConfigSource != "" {
		t.Fatalf("config source = %q, want empty for a flags-only run", opts.ConfigSource)
	}
}

func TestResolveArgsBuiltInProfileProvenanceSurvivesDiscoveredConfig(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, ".clawscan.yml"), `version: 1
profiles:
  unrelated:
    scanners:
      - agentverus
`)

	opts, err := ResolveArgs([]string{"./skill", "--profile", "clawhub", "--discover-config"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if opts.ConfigSource != "built-in" {
		t.Fatalf("config source = %q, want built-in (unrelated discovered config must not claim provenance)", opts.ConfigSource)
	}

	opts, err = ResolveArgs([]string{"./skill", "--profile", "clawhub", "--discover-config"}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if opts.ConfigSource != "built-in" {
		t.Fatalf("config source = %q, want built-in when discovery finds nothing", opts.ConfigSource)
	}
}

func TestResolveArgsUnknownProfileDoesNotDiscoverConfig(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, ".clawscan.yml"), `version: 1
profiles:
  custom:
    scanners:
      - socket
`)

	_, err := ResolveArgs([]string{"./skill", "--profile", "custom"}, dir)
	if err == nil {
		t.Fatal("expected unknown profile error")
	}
	want := "Unknown profile: custom (available: clawhub, clawhub-aig, clawhub-template, openclaw-install-policy)"
	if err.Error() != want {
		t.Fatalf("error = %q, want %q", err, want)
	}
}

func TestResolveArgsDiscoverConfigFlag_RestoresOldBehavior(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  custom:
    scanners:
      - agentverus
`)

	opts, err := ResolveArgs([]string{"./skill", "--profile", "custom", "--discover-config"}, dir)
	if err != nil {
		t.Fatal(err)
	}

	if opts.Profile != "custom" {
		t.Fatalf("profile = %q", opts.Profile)
	}
	if opts.ConfigSource != config {
		t.Fatalf("config source = %q, want %q", opts.ConfigSource, config)
	}
	if !opts.DiscoverConfig {
		t.Fatal("DiscoverConfig = false, want true")
	}
}

func TestResolveArgsDiscoverConfigRequiresProfile(t *testing.T) {
	// Without a profile the run would record the discovered file as its
	// ConfigSource while applying none of its settings (sandbox mode/image/
	// env); rejecting is honest, silently ignoring the config is not.
	_, err := ResolveArgs([]string{"./skill", "--scanner", "agentverus", "--discover-config"}, t.TempDir())
	if err == nil {
		t.Fatal("expected error for --discover-config without --profile")
	}
	if !strings.Contains(err.Error(), "--discover-config requires --profile") {
		t.Fatalf("err = %v", err)
	}
}

func TestResolveArgsConfigAndDiscoverConfigFlagsAreMutuallyExclusive(t *testing.T) {
	dir := t.TempDir()
	_, err := ResolveArgs([]string{"./skill", "--config", "config.yml", "--discover-config", "--scanner", "agentverus"}, dir)
	if err == nil {
		t.Fatal("expected error for --config and --discover-config together")
	}
	if !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("err = %v", err)
	}
}

func TestResolveArgsExplicitConfigUsesExplicitSource(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, ".clawscan.yml"), `version: 1
profiles:
  builtin:
    scanners:
      - agentverus
`)
	explicit := filepath.Join(dir, "custom.yml")
	writeFile(t, explicit, `version: 1
profiles:
  custom:
    scanners:
      - socket
`)

	opts, err := ResolveArgs([]string{"./skill", "--config", explicit, "--profile", "custom"}, dir)
	if err != nil {
		t.Fatal(err)
	}

	if opts.ConfigSource != explicit {
		t.Fatalf("config source = %q", opts.ConfigSource)
	}
}

func TestResolveArgsAllowsExplicitProfileWithoutTarget(t *testing.T) {
	dir := t.TempDir()

	opts, err := ResolveArgs([]string{"--profile", "clawhub"}, dir)
	if err != nil {
		t.Fatal(err)
	}

	if opts.Target != "" {
		t.Fatalf("target = %q", opts.Target)
	}
	if got := strings.Join(opts.Scanners, ","); got != "skillspector,aig" {
		t.Fatalf("scanners = %q", got)
	}
}

func TestResolveArgsClawHubProfileNeedsOnlyJudgeCredentials(t *testing.T) {
	opts, err := ResolveArgs([]string{"./skill", "--profile", "clawhub"}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// OPENAI_API_KEY is already required by the ClawHub Codex judge for this
	// profile, and aig's requirement is satisfied by that same key.
	if err := runner.ValidateRequirements(opts, map[string]string{"OPENAI_API_KEY": "present"}); err != nil {
		t.Fatalf("unexpected requirement error: %v", err)
	}
	if strings.Contains(strings.Join(opts.Sandbox.Env, ","), "VIRUSTOTAL_API_KEY") {
		t.Fatalf("clawhub sandbox env still includes VirusTotal: %v", opts.Sandbox.Env)
	}
}

func TestResolveArgsAllowsExplicitScannerWithoutTarget(t *testing.T) {
	opts, err := ResolveArgs([]string{"--scanner", "agentverus"}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if opts.Target != "" {
		t.Fatalf("target = %q", opts.Target)
	}
	if opts.Profile != "" {
		t.Fatalf("profile = %q", opts.Profile)
	}
	if got := strings.Join(opts.Scanners, ","); got != "agentverus" {
		t.Fatalf("scanners = %q", got)
	}
}

func TestResolveBenchmarkRunSetForwardsPredictionsOutput(t *testing.T) {
	resolved, err := ResolveBenchmarkRunSet("clawhub-security-signals", []string{
		"--scanner", "agentverus",
		"--predictions-output", "./submission/predictions.jsonl",
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	opts := resolved.Options[0]
	if opts.Benchmark == nil {
		t.Fatal("missing benchmark options")
	}
	if opts.Benchmark.PredictionsOutputPath != "./submission/predictions.jsonl" {
		t.Fatalf("predictions output = %q", opts.Benchmark.PredictionsOutputPath)
	}
}

func TestResolveBenchmarkRunSetForwardsIDsSource(t *testing.T) {
	resolved, err := ResolveBenchmarkRunSet("SkillTrustBench", []string{
		"--scanner", "agentverus",
		"--ids", "./subset.jsonl",
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	opts := resolved.Options[0]
	if opts.Benchmark == nil {
		t.Fatal("missing benchmark options")
	}
	if opts.Benchmark.IDsSource != "./subset.jsonl" {
		t.Fatalf("ids source = %q", opts.Benchmark.IDsSource)
	}
}

func TestResolveBenchmarkRunSetUsesDocumentedClawHubAIGCandidateCommand(t *testing.T) {
	const subset = "https://huggingface.co/datasets/cuhk-zhuque/SkillTrustBench-results/resolve/main/data/evaluation_subset_10pct.jsonl"

	resolved, err := ResolveBenchmarkRunSet("SkillTrustBench", []string{
		"--profile", "clawhub-aig",
		"--ids", subset,
		"--output", "./artifacts/skilltrustbench-clawhub-aig.json",
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	opts := resolved.Options[0]
	if opts.Profile != "clawhub-aig" {
		t.Fatalf("profile = %q", opts.Profile)
	}
	if got := strings.Join(opts.Scanners, ","); got != "skillspector,aig" {
		t.Fatalf("scanners = %q", got)
	}
	if opts.Benchmark == nil || opts.Benchmark.IDsSource != subset {
		t.Fatalf("benchmark = %#v", opts.Benchmark)
	}
	if opts.OutputPath != "./artifacts/skilltrustbench-clawhub-aig.json" {
		t.Fatalf("output path = %q", opts.OutputPath)
	}
}

func TestResolveBenchmarkRunSetRejectsIDsWithLimitOrOffset(t *testing.T) {
	for _, args := range [][]string{
		{"--scanner", "agentverus", "--ids", "./subset.jsonl", "--limit", "1"},
		{"--scanner", "agentverus", "--ids", "./subset.jsonl", "--offset", "1"},
	} {
		_, err := ResolveBenchmarkRunSet("SkillTrustBench", args, t.TempDir())
		if err == nil || err.Error() != "--ids is mutually exclusive with --limit and --offset" {
			t.Fatalf("args = %#v err = %v", args, err)
		}
	}
}

func TestResolveBenchmarkRunSetUsesProposalClawHubProfileBeforeBuiltIn(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "proposals", "GHSA-abcd-1234-5678", "clawscan.yml"), `version: 1
profiles:
  clawhub:
    scanners:
      - agentverus
    json: true
`)

	resolved, err := ResolveBenchmarkRunSet("SkillTrustBench", []string{
		"--config", "proposals/GHSA-abcd-1234-5678/clawscan.yml",
		"--profile", "clawhub",
		"--output", "./artifacts/skilltrustbench-candidate.json",
	}, dir)
	if err != nil {
		t.Fatal(err)
	}

	opts := resolved.Options[0]
	if opts.Profile != "clawhub" {
		t.Fatalf("profile = %q", opts.Profile)
	}
	if opts.Benchmark == nil || opts.Benchmark.ID != "cuhk-zhuque/SkillTrustBench" || opts.Benchmark.Split != "benchmark" {
		t.Fatalf("benchmark = %#v", opts.Benchmark)
	}
	if got := strings.Join(opts.Scanners, ","); got != "agentverus" {
		t.Fatalf("scanners = %q", got)
	}
	if opts.Judge != nil {
		t.Fatalf("expected proposal profile to shadow built-in judge, got %#v", opts.Judge)
	}
	if !opts.JSON {
		t.Fatal("expected proposal profile json setting")
	}
	if opts.OutputPath != "./artifacts/skilltrustbench-candidate.json" {
		t.Fatalf("output = %q", opts.OutputPath)
	}
}

func TestResolveArgsDiscoversNearestProjectConfigAndShadowsBuiltIn(t *testing.T) {
	dir := t.TempDir()
	parent := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, parent, `version: 1
profiles:
  clawhub:
    scanners:
      - socket
`)
	child := filepath.Join(dir, "nested")
	if err := os.Mkdir(child, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(child, ".clawscan.yml"), `version: 1
profiles:
  clawhub:
    scanners:
      - agentverus
    json: true
`)

	opts, err := ResolveArgs([]string{"./skill", "--profile", "clawhub", "--discover-config"}, child)
	if err != nil {
		t.Fatal(err)
	}

	if got := strings.Join(opts.Scanners, ","); got != "agentverus" {
		t.Fatalf("scanners = %q", got)
	}
	if !opts.JSON {
		t.Fatal("expected project profile json setting")
	}
}

func TestResolveArgsLoadsExplicitConfigAndSkipsDiscovery(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, ".clawscan.yml"), `version: 1
profiles:
  local:
    scanners:
      - socket
`)
	config := filepath.Join(dir, "security", "profile.yml")
	writeFile(t, config, `version: 1
profiles:
  local:
    scanners:
      - agentverus
    output: results/run.json
`)

	opts, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "local"}, dir)
	if err != nil {
		t.Fatal(err)
	}

	if got := strings.Join(opts.Scanners, ","); got != "agentverus" {
		t.Fatalf("scanners = %q", got)
	}
	wantOutput := filepath.Join(dir, "security", "results", "run.json")
	if opts.OutputPath != wantOutput {
		t.Fatalf("output = %q, want %q", opts.OutputPath, wantOutput)
	}
}

func TestResolveArgsLoadsRelativeExplicitConfigFromCWD(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "security", "profile.yml")
	writeFile(t, config, `version: 1
profiles:
  local:
    scanners:
      - agentverus
`)

	opts, err := ResolveArgs([]string{"./skill", "--config", "security/profile.yml", "--profile", "local"}, dir)
	if err != nil {
		t.Fatal(err)
	}

	if got := strings.Join(opts.Scanners, ","); got != "agentverus" {
		t.Fatalf("scanners = %q", got)
	}
}

func TestResolveArgsRejectsAmbiguousDiscoveredConfig(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, ".clawscan.yml"), "version: 1\nprofiles: {}\n")
	writeFile(t, filepath.Join(dir, ".clawscan.yaml"), "version: 1\nprofiles: {}\n")

	_, err := ResolveArgs([]string{"./skill", "--profile", "clawhub", "--discover-config"}, dir)
	if err == nil || !strings.Contains(err.Error(), "Ambiguous ClawScan config files") {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(err.Error(), ".clawscan.yml") || !strings.Contains(err.Error(), ".clawscan.yaml") {
		t.Fatalf("err = %v", err)
	}
}

func TestResolveArgsRejectsMalformedYAML(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, ".clawscan.yml"), "version: [\n")

	_, err := ResolveArgs([]string{"./skill", "--profile", "clawhub", "--discover-config"}, dir)
	if err == nil || !strings.Contains(err.Error(), "parse ClawScan config") {
		t.Fatalf("err = %v", err)
	}
}

func TestResolveArgsRejectsUnsupportedVersionAndUnknownFields(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "config.yml")
	writeFile(t, config, "version: 2\nprofiles: {}\n")

	_, err := ResolveArgs([]string{"./skill", "--config", config}, dir)
	if err == nil || err.Error() != "Unsupported ClawScan config version: 2" {
		t.Fatalf("err = %v", err)
	}

	writeFile(t, config, "version: 1\nprofiles: {}\ndefaultProfile: clawhub\n")
	_, err = ResolveArgs([]string{"./skill", "--config", config}, dir)
	if err == nil || !strings.Contains(err.Error(), "field defaultProfile not found") {
		t.Fatalf("err = %v", err)
	}

	writeFile(t, config, "version: 1\nprofiles:\n  review:\n    scanners:\n      - id: custom\n        command: custom {{target}}\n        token: example\n")
	_, err = ResolveArgs([]string{"./skill", "--config", config}, dir)
	if err == nil || !strings.Contains(err.Error(), "field token not found") {
		t.Fatalf("err = %v", err)
	}
}

func TestResolveArgsAppliesCLIOverrides(t *testing.T) {
	dir := t.TempDir()
	fixture := filepath.Join(dir, "socket.json")
	writeFile(t, fixture, `{"ok":true}`)

	opts, err := ResolveArgs([]string{
		"./skill",
		"--profile", "clawhub",
		"--scanner", "socket",
		"--scanner-result", "socket=" + fixture,
		"--output", "cli.json",
		"--json",
		"--judge", "judge --out {{ output }}",
		"--sandbox", "off",
		"--sandbox-image", "ghcr.io/acme/runtime:v1",
		"--sandbox-env", "ANTHROPIC_API_KEY",
	}, dir)
	if err != nil {
		t.Fatal(err)
	}

	if got := strings.Join(opts.Scanners, ","); got != "socket" {
		t.Fatalf("scanners = %q", got)
	}
	if opts.ScannerResultPaths["socket"] != fixture {
		t.Fatalf("scanner results = %#v", opts.ScannerResultPaths)
	}
	if opts.OutputPath != "cli.json" {
		t.Fatalf("output = %q", opts.OutputPath)
	}
	if !opts.JSON {
		t.Fatal("expected json override")
	}
	if opts.Judge == nil || opts.Judge.Command != "judge --out {{ output }}" {
		t.Fatalf("judge = %#v", opts.Judge)
	}
	if opts.Sandbox.Mode != "off" {
		t.Fatalf("sandbox mode = %q", opts.Sandbox.Mode)
	}
	if opts.Sandbox.Image != "ghcr.io/acme/runtime:v1" {
		t.Fatalf("sandbox image = %q", opts.Sandbox.Image)
	}
	if got := strings.Join(opts.Sandbox.Env, ","); got != clawHubSandboxEnv+",ANTHROPIC_API_KEY" {
		t.Fatalf("sandbox env = %q", got)
	}
}

func TestResolveArgsSupportsSandboxConfig(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
sandbox:
  mode: docker
  image: ghcr.io/acme/default-runtime:v1
  env:
    - OPENAI_API_KEY
profiles:
  review:
    scanners:
      - agentverus
    sandbox:
      image: ghcr.io/acme/review-runtime:v2
      env:
        - ANTHROPIC_API_KEY
`)

	opts, err := ResolveArgs([]string{"./skill", "--profile", "review", "--discover-config"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if opts.Sandbox.Mode != "docker" {
		t.Fatalf("sandbox mode = %q", opts.Sandbox.Mode)
	}
	if opts.Sandbox.Image != "ghcr.io/acme/review-runtime:v2" {
		t.Fatalf("sandbox image = %q", opts.Sandbox.Image)
	}
	if got := strings.Join(opts.Sandbox.Env, ","); got != "OPENAI_API_KEY,ANTHROPIC_API_KEY" {
		t.Fatalf("sandbox env = %q", got)
	}
}

func TestResolveArgsSupportsSandboxMountConfig(t *testing.T) {
	dir := t.TempDir()
	readOnlyDir := t.TempDir()
	writableDir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, "version: 1\n"+
		"sandbox:\n"+
		"  mounts:\n"+
		"    - "+readOnlyDir+"\n"+
		"    - path: "+writableDir+"\n"+
		"      write: true\n"+
		"profiles:\n"+
		"  review:\n"+
		"    scanners:\n"+
		"      - agentverus\n")

	opts, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []runner.SandboxMount{
		{Path: readOnlyDir},
		{Path: writableDir, Write: true},
	}
	if !reflect.DeepEqual(opts.Sandbox.Mounts, want) {
		t.Fatalf("sandbox mounts = %#v, want %#v", opts.Sandbox.Mounts, want)
	}
}

func TestResolveArgsValidatesSandboxMountConfig(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		wantErr string
	}{
		{name: "relative", path: "relative/rules", wantErr: "must be absolute"},
		{name: "missing", path: filepath.Join(t.TempDir(), "missing"), wantErr: "does not exist"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			config := filepath.Join(dir, ".clawscan.yml")
			writeFile(t, config, "version: 1\n"+
				"sandbox:\n"+
				"  mounts:\n"+
				"    - "+test.path+"\n"+
				"profiles:\n"+
				"  review:\n"+
				"    scanners:\n"+
				"      - agentverus\n")

			_, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("err = %v, want substring %q", err, test.wantErr)
			}
		})
	}
}

func TestResolveArgsRejectsUnrequestedScannerResultAfterOverrides(t *testing.T) {
	_, err := ResolveArgs([]string{
		"./skill",
		"--profile", "clawhub",
		"--scanner", "agentverus",
		"--scanner-result", "socket=./socket.json",
	}, t.TempDir())
	if err == nil || err.Error() != "Scanner result provided for unrequested scanner: socket" {
		t.Fatalf("err = %v", err)
	}
}

func TestResolveArgsResolvesConfigRelativeJudgePlaceholderPaths(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "security", ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - agentverus
    judge:
      command: judge --prompt {{ prompt:./prompts/review.md }} --schema {{ output_schema:schemas/out.json }} --out {{ output }}
`)

	opts, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
	if err != nil {
		t.Fatal(err)
	}

	wantPrompt := "{{ prompt:" + filepath.Join(dir, "security", "prompts", "review.md") + " }}"
	wantSchema := "{{ output_schema:" + filepath.Join(dir, "security", "schemas", "out.json") + " }}"
	if opts.Judge == nil || !strings.Contains(opts.Judge.Command, wantPrompt) || !strings.Contains(opts.Judge.Command, wantSchema) {
		t.Fatalf("judge command = %#v", opts.Judge)
	}
}

func TestResolveArgsRejectsSecretValuesInConfig(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  bad:
    scanners:
      - agentverus
    env:
      OPENAI_API_KEY: secret
`)

	_, err := ResolveArgs([]string{"./skill", "--profile", "bad", "--discover-config"}, dir)
	if err == nil || !strings.Contains(err.Error(), "field env not found") {
		t.Fatalf("err = %v", err)
	}
}

func TestResolveArgsRejectsDuplicateScanners(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  dup:
    scanners:
      - agentverus
      - agentverus
`)

	_, err := ResolveArgs([]string{"./skill", "--profile", "dup", "--discover-config"}, dir)
	if err == nil || err.Error() != "Duplicate scanner in profile dup: agentverus" {
		t.Fatalf("err = %v", err)
	}
}

func TestResolveArgsParsesUserDefinedScannerAlongsideBuiltIn(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - agentverus
      - id: my-scanner
        command: my-scanner --json {{target}}
        env:
          - MY_SCANNER_MODE
        secretEnv:
          - MY_SCANNER_TOKEN
        targets:
          - plugin
`)

	opts, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(opts.Scanners, ","); got != "agentverus,my-scanner" {
		t.Fatalf("scanners = %q", got)
	}
	adapter, ok := opts.ScannerRegistry.Adapter("my-scanner")
	if !ok {
		t.Fatal("custom scanner missing from run registry")
	}
	if adapter.SupportsTargetKind("skill") {
		t.Fatal("plugin-only custom scanner unexpectedly supports skill targets")
	}
	if !adapter.SupportsTargetKind("plugin") {
		t.Fatal("plugin-only custom scanner does not support plugin targets")
	}
	if got := adapter.Info().RequiredEnv; !reflect.DeepEqual(got, []string{"MY_SCANNER_MODE", "MY_SCANNER_TOKEN"}) {
		t.Fatalf("required env = %#v", got)
	}
}

func TestResolveArgsParsesUserDefinedScannerExitCodeGateRules(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: blocker
        command: blocker {{target}}
        gate:
          blockOnExitCode: nonzero
      - id: warner
        command: warner {{target}}
        gate:
          warnOnExitCode: [1, 2, 3]
`)

	opts, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	block := opts.GateRules["blocker"].BlockOnExitCode
	if block == nil || !block.Nonzero {
		t.Fatalf("block rule = %#v", block)
	}
	warn := opts.GateRules["warner"].WarnOnExitCode
	if warn == nil || !reflect.DeepEqual(warn.Codes, []int{1, 2, 3}) {
		t.Fatalf("warn rule = %#v", warn)
	}
}

func TestResolveArgsAttachesDeclarativeJSONRulesToBuiltInScanner(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: skillspector
        gate:
          rules:
            - id: do-not-install
              path: risk_assessment.recommendation
              equals: DO_NOT_INSTALL
              action: block
          blockOnExitCode: 1
`)

	opts, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(opts.Scanners, ","); got != "skillspector" {
		t.Fatalf("scanners = %q", got)
	}
	rules := opts.GateRules["skillspector"].JSONRules
	if len(rules) != 1 {
		t.Fatalf("JSON gate rules = %#v", rules)
	}
	if rule := rules[0]; rule.ID != "do-not-install" || !reflect.DeepEqual(rule.Paths, []string{"risk_assessment.recommendation"}) ||
		rule.Action != "block" || !bytes.Equal(rule.Equals, []byte(`"DO_NOT_INSTALL"`)) || rule.Exists {
		t.Fatalf("JSON gate rule = %#v", rule)
	}
	if got := opts.GateRules["skillspector"].BlockOnExitCode.Codes; !reflect.DeepEqual(got, []int{1}) {
		t.Fatalf("exit-code policy = %#v", opts.GateRules["skillspector"])
	}
	adapter, ok := opts.ScannerRegistry.Adapter("skillspector")
	if !ok || adapter.ID() != "skillspector" {
		t.Fatalf("built-in scanner adapter = %#v, present = %v", adapter, ok)
	}
}

func TestResolveArgsAttachesDeclarativeJSONRulesToCommandScanner(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: third-party
        command: third-party --json {{target}}
        gate:
          rules:
            - id: critical-risk
              path: result.risk
              equals: critical
              action: block
`)

	opts, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	rules := opts.GateRules["third-party"].JSONRules
	if len(rules) != 1 || rules[0].ID != "critical-risk" || !reflect.DeepEqual(rules[0].Paths, []string{"result.risk"}) {
		t.Fatalf("JSON gate rules = %#v", rules)
	}
}

func TestResolveArgsPreservesExactJSONGateNumber(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: skillspector
        gate:
          rules:
            - id: exact-sequence
              path: result.sequence
              equals: 9007199254740993.0
              action: block
`)

	opts, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	rules := opts.GateRules["skillspector"].JSONRules
	if len(rules) != 1 || !bytes.Equal(rules[0].Equals, []byte(`9007199254740993.0`)) {
		t.Fatalf("JSON gate rules = %#v", rules)
	}
}

func TestCommandScannerDeclarativeJSONRuleGatesUnchangedOutput(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "skill")
	writeFile(t, filepath.Join(target, "SKILL.md"), "# Demo\n")
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: third-party
        command: third-party --json {{target}}
        gate:
          rules:
            - id: critical-risk
              path: result.risk
              equals: critical
              action: block
`)

	opts, err := ResolveArgs([]string{target, "--config", config, "--profile", "review", "--sandbox", "off"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	raw := `{"result":{"risk":"critical"},"scanner":"third-party"}`
	artifact, err := runner.Run(opts, runner.RunContext{
		Env: map[string]string{}, CommandRunner: &profileCommandRunner{stdout: raw},
	})
	if err != nil {
		t.Fatal(err)
	}
	if artifact.Gate != "block" || len(artifact.GateRules) != 1 {
		t.Fatalf("gate = %q, rules = %#v", artifact.Gate, artifact.GateRules)
	}
	rule := artifact.GateRules[0]
	if rule.Scanner != "third-party" || rule.Rule != "critical-risk" || rule.Path != "result.risk" ||
		!bytes.Equal(rule.Value, []byte(`"critical"`)) || rule.Action != "block" {
		t.Fatalf("gate rule = %#v", rule)
	}
	if got := string(artifact.Scanners["third-party"].Raw); got != raw {
		t.Fatalf("raw scanner output changed\nwant %s\ngot  %s", raw, got)
	}
}

func TestResolveArgsRejectsInvalidDeclarativeJSONGateRules(t *testing.T) {
	tests := []struct {
		name  string
		rules string
		want  string
	}{
		{name: "empty rules", rules: "[]", want: "scanner gate rules must not be empty"},
		{name: "null rules", rules: "null", want: "scanner gate rules must not be null"},
		{name: "missing id", rules: "[{path: result.risk, equals: critical, action: block}]", want: "JSON gate rule id must not be empty"},
		{name: "missing path", rules: "[{id: critical-risk, equals: critical, action: block}]", want: "JSON gate rule critical-risk path must not be empty"},
		{name: "empty path list", rules: "[{id: critical-risk, path: [], equals: critical, action: block}]", want: "JSON gate rule critical-risk path list must not be empty"},
		{name: "boolean path", rules: "[{id: critical-risk, path: true, equals: critical, action: block}]", want: "JSON gate rule critical-risk path must be a string or list of strings"},
		{name: "number in path list", rules: "[{id: critical-risk, path: [result.risk, 7], equals: critical, action: block}]", want: "JSON gate rule critical-risk path must be a string or list of strings"},
		{name: "invalid path", rules: `[{id: critical-risk, path: "findings[0].severity", equals: critical, action: block}]`, want: "JSON gate rule critical-risk path"},
		{name: "duplicate path", rules: "[{id: critical-risk, path: [result.risk, result.risk], equals: critical, action: block}]", want: "JSON gate rule critical-risk has duplicate path"},
		{name: "missing action", rules: "[{id: critical-risk, path: result.risk, equals: critical}]", want: "JSON gate rule critical-risk action must be warn or block"},
		{name: "invalid action", rules: "[{id: critical-risk, path: result.risk, equals: critical, action: pass}]", want: "JSON gate rule critical-risk action must be warn or block"},
		{name: "missing predicate", rules: "[{id: critical-risk, path: result.risk, action: block}]", want: "JSON gate rule critical-risk must include exactly one of equals or exists: true"},
		{name: "two predicates", rules: "[{id: critical-risk, path: result.risk, equals: critical, exists: true, action: block}]", want: "JSON gate rule critical-risk must include exactly one of equals or exists: true"},
		{name: "false exists", rules: "[{id: critical-risk, path: result.risk, exists: false, action: block}]", want: "JSON gate rule critical-risk exists must be true"},
		{name: "string exists", rules: `[{id: critical-risk, path: result.risk, exists: "true", action: block}]`, want: "JSON gate rule critical-risk exists must be true"},
		{name: "false exists with equals", rules: "[{id: critical-risk, path: result.risk, equals: critical, exists: false, action: block}]", want: "JSON gate rule critical-risk exists must be true"},
		{name: "null equals", rules: "[{id: critical-risk, path: result.risk, equals: null, action: block}]", want: "JSON gate rule critical-risk equals must be a string, number, or boolean"},
		{name: "object equals", rules: "[{id: critical-risk, path: result.risk, equals: {severity: critical}, action: block}]", want: "JSON gate rule critical-risk equals must be a string, number, or boolean"},
		{name: "invalid tagged boolean", rules: "[{id: critical-risk, path: result.risk, equals: !!bool nope, action: block}]", want: "JSON gate rule critical-risk equals must be a boolean"},
		{name: "boolean tagged as number", rules: "[{id: critical-risk, path: result.risk, equals: !!float true, action: block}]", want: "JSON gate rule critical-risk equals must be a finite JSON number"},
		{name: "float tagged as integer", rules: "[{id: critical-risk, path: result.risk, equals: !!int 1.5, action: block}]", want: "JSON gate rule critical-risk equals must be a JSON integer"},
		{name: "non-finite number", rules: "[{id: critical-risk, path: result.risk, equals: .nan, action: block}]", want: "JSON gate rule critical-risk equals must be a finite JSON number"},
		{name: "invalid normalize", rules: "[{id: critical-risk, path: result.risk, equals: critical, normalize: lowercase, action: block}]", want: "JSON gate rule critical-risk normalize must be identifier"},
		{name: "normalize number", rules: "[{id: critical-risk, path: result.risk, equals: 7, normalize: identifier, action: block}]", want: "JSON gate rule critical-risk normalize requires a string equals value"},
		{name: "normalize exists", rules: "[{id: critical-risk, path: result.risk, exists: true, normalize: identifier, action: block}]", want: "JSON gate rule critical-risk normalize requires a string equals value"},
		{name: "invalid fallback", rules: "[{id: critical-risk, path: result.risk, equals: critical, fallback: value, action: block}]", want: "JSON gate rule critical-risk fallback must be root"},
		{name: "unknown field", rules: "[{id: critical-risk, path: result.risk, equals: critical, action: block, message: nope}]", want: "field message not found"},
		{name: "duplicate field", rules: "[{id: critical-risk, path: result.risk, equals: high, equals: critical, action: block}]", want: "JSON gate rule critical-risk has duplicate field equals"},
		{name: "duplicate id", rules: "[{id: risk, path: result.risk, equals: high, action: warn}, {id: risk, path: result.risk, equals: critical, action: block}]", want: "duplicate JSON gate rule id risk"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			config := filepath.Join(dir, ".clawscan.yml")
			writeFile(t, config, "version: 1\nprofiles:\n  review:\n    scanners:\n      - id: demo\n        command: demo {{target}}\n        gate:\n          rules: "+test.rules+"\n")
			_, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestResolveArgsAcceptsSingleExitCodeGateRule(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: blocker
        command: blocker {{target}}
        gate:
          blockOnExitCode: 7
`)
	opts, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := opts.GateRules["blocker"].BlockOnExitCode.Codes; !reflect.DeepEqual(got, []int{7}) {
		t.Fatalf("codes = %#v", got)
	}
}

func TestProfileScannerExitCodeGateRulesRoundTripYAML(t *testing.T) {
	scanner := ProfileScanner{
		ID: "demo", Command: "demo {{target}}", custom: true,
		Gate: &ProfileScannerGate{
			BlockOnExitCode: &profileExitCodeRule{Nonzero: true},
			WarnOnExitCode:  &profileExitCodeRule{Codes: []int{0}},
		},
	}
	encoded, err := yaml.Marshal(scanner)
	if err != nil {
		t.Fatal(err)
	}
	var decoded ProfileScanner
	if err := yaml.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("round trip failed for %s: %v", encoded, err)
	}
	if decoded.Gate == nil || !decoded.Gate.BlockOnExitCode.Nonzero || !reflect.DeepEqual(decoded.Gate.WarnOnExitCode.Codes, []int{0}) {
		t.Fatalf("decoded scanner = %#v from %s", decoded, encoded)
	}
}

func TestResolveArgsRejectsInvalidExitCodeGateRules(t *testing.T) {
	tests := []struct {
		name  string
		rules string
		want  string
	}{
		{name: "negative", rules: "blockOnExitCode: -1", want: "must contain only integers from 0 through 124"},
		{name: "reserved scalar", rules: "blockOnExitCode: 125", want: "must contain only integers from 0 through 124"},
		{name: "reserved list member", rules: "blockOnExitCode: [1, 125]", want: "must contain only integers from 0 through 124"},
		{name: "non integer", rules: "blockOnExitCode: nope", want: `must be an integer from 0 through 124, a list of those integers, or "nonzero"`},
		{name: "empty list", rules: "blockOnExitCode: []", want: "must not be an empty list"},
		{name: "null rule", rules: "blockOnExitCode: null", want: "scanner gate blockOnExitCode must not be null"},
		{name: "empty gate", rules: "{}", want: "scanner gate must include blockOnExitCode, warnOnExitCode, or rules"},
		{name: "null gate", rules: "null", want: "scanner gate must be an object"},
		{name: "block nonzero overlap", rules: "blockOnExitCode: nonzero\n          warnOnExitCode: [0, 2]", want: "blockOnExitCode and warnOnExitCode both claim exit code 2"},
		{name: "warn nonzero overlap", rules: "blockOnExitCode: [0, 2]\n          warnOnExitCode: nonzero", want: "blockOnExitCode and warnOnExitCode both claim exit code 2"},
		{name: "both nonzero overlap", rules: "blockOnExitCode: nonzero\n          warnOnExitCode: nonzero", want: "blockOnExitCode and warnOnExitCode both claim exit code 1"},
		{name: "list overlap", rules: "blockOnExitCode: [1, 2]\n          warnOnExitCode: [2, 3]", want: "blockOnExitCode and warnOnExitCode both claim exit code 2"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			config := filepath.Join(dir, ".clawscan.yml")
			writeFile(t, config, "version: 1\nprofiles:\n  review:\n    scanners:\n      - id: demo\n        command: demo {{target}}\n        gate:\n          "+test.rules+"\n")
			_, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestResolveArgsAcceptsAliasedExitCodeGateRule(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: blocker
        command: blocker {{target}}
        gate:
          blockOnExitCode: &shared-code 7
      - id: warner
        command: warner {{target}}
        gate:
          warnOnExitCode: *shared-code
`)
	opts, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := opts.GateRules["warner"].WarnOnExitCode.Codes; !reflect.DeepEqual(got, []int{7}) {
		t.Fatalf("aliased codes = %#v", got)
	}
}

func TestResolveArgsRejectsGateAliasToNull(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: demo
        command: demo {{target}}
        env: &empty null
        gate: *empty
`)
	_, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
	if err == nil || !strings.Contains(err.Error(), "scanner gate must be an object") {
		t.Fatalf("err = %v", err)
	}
}

func TestGateRuleForProfileScannerExcludedByCLIOverrideIsDropped(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "skill")
	writeFile(t, filepath.Join(target, "SKILL.md"), "# Demo\n")
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: absent-scanner
        command: absent {{target}}
        gate:
          blockOnExitCode: nonzero
`)
	opts, err := ResolveArgs([]string{target, "--config", config, "--profile", "review", "--scanner", "agentverus", "--sandbox", "off"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(opts.GateRules) != 0 {
		t.Fatalf("gate rules = %#v", opts.GateRules)
	}
	commandRunner := &profileCommandRunner{stdout: `{}`}
	artifact, err := runner.Run(opts, runner.RunContext{Env: map[string]string{}, CommandRunner: commandRunner})
	if err != nil {
		t.Fatal(err)
	}
	if artifact.Gate != "pass" || len(artifact.GateRules) != 0 {
		t.Fatalf("gate = %q, rules = %#v", artifact.Gate, artifact.GateRules)
	}

	benchmark, err := ResolveBenchmarkRunSet("clawhub-security-signals", []string{
		"--config", config, "--profile", "review", "--scanner", "agentverus", "--sandbox", "off",
	}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := benchmark.Options[0].GateRules; len(got) != 0 {
		t.Fatalf("benchmark gate rules = %#v", got)
	}
}

func TestAllProfilesCLIOverrideDropsExcludedGateRules(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  alpha:
    scanners:
      - id: alpha-scanner
        command: alpha {{target}}
        gate:
          blockOnExitCode: nonzero
  beta:
    scanners:
      - id: beta-scanner
        command: beta {{target}}
        gate:
          warnOnExitCode: 2
`)
	resolved, err := ResolveRunSet([]string{
		"--config", config, "--scanner", "agentverus", "--sandbox", "off",
	}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if !resolved.AllProfiles || len(resolved.Options) != 2 {
		t.Fatalf("resolved = %#v", resolved)
	}
	for _, opts := range resolved.Options {
		if len(opts.GateRules) != 0 {
			t.Fatalf("%s gate rules = %#v", opts.Profile, opts.GateRules)
		}
	}
}

func TestResolveArgsRejectsUserDefinedScannerIDCollision(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: agentverus
        command: custom-static {{target}}
`)

	_, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
	if err == nil || err.Error() != "User-defined scanner agentverus collides with a built-in scanner ID" {
		t.Fatalf("err = %v", err)
	}
}

func TestResolveArgsRejectsIncompleteUserDefinedScanner(t *testing.T) {
	for _, test := range []struct {
		name    string
		entry   string
		wantErr string
	}{
		{name: "missing id", entry: "command: scanner {{target}}", wantErr: "User-defined scanner in profile review must include a non-empty id"},
		{name: "missing command", entry: "id: my-scanner", wantErr: "User-defined scanner my-scanner in profile review must include a non-empty command"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			config := filepath.Join(dir, ".clawscan.yml")
			writeFile(t, config, "version: 1\nprofiles:\n  review:\n    scanners:\n      - "+test.entry+"\n")

			_, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
			if err == nil || err.Error() != test.wantErr {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestResolveArgsRejectsUnknownUserDefinedScannerTarget(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: my-scanner
        command: my-scanner {{target}}
        targets:
          - package
`)

	_, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
	if err == nil || err.Error() != "User-defined scanner my-scanner in profile review has unsupported target kind: package" {
		t.Fatalf("err = %v", err)
	}
}

func TestResolveArgsRejectsInvalidUserDefinedScannerID(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: foo=bar
        command: scanner {{target}}
`)

	_, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
	if err == nil || err.Error() != "User-defined scanner foo=bar in profile review has invalid id; use lowercase letters, digits, underscores, and hyphens, starting with a letter or digit" {
		t.Fatalf("err = %v", err)
	}
}

func TestResolveArgsRejectsUppercaseUserDefinedScannerID(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: Foo
        command: scanner {{target}}
`)

	_, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
	if err == nil || err.Error() != "User-defined scanner Foo in profile review has invalid id; use lowercase letters, digits, underscores, and hyphens, starting with a letter or digit" {
		t.Fatalf("err = %v", err)
	}
}

func TestResolveArgsRejectsOversizedUserDefinedScannerID(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	longID := strings.Repeat("a", 65)
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: `+longID+`
        command: scanner {{target}}
`)

	_, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
	if err == nil || err.Error() != "User-defined scanner id in profile review is 65 characters; scanner IDs are used as file names and must be at most 64 characters" {
		t.Fatalf("err = %v", err)
	}
}

func TestResolveArgsRejectsInlineUserDefinedScannerEnvValue(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: my-scanner
        command: my-scanner {{target}}
        env:
          - API_TOKEN=sk-live-secret
`)

	_, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
	want := `User-defined scanner my-scanner in profile review has an invalid env entry "API_TOKEN"; declare bare variable names and set values in the environment, not inline`
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
	if err != nil && strings.Contains(err.Error(), "sk-live-secret") {
		t.Fatalf("error leaked the inline env value: %v", err)
	}
}

func TestResolveArgsRejectsInlineUserDefinedScannerSecretEnvValue(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: my-scanner
        command: my-scanner {{target}}
        secretEnv:
          - SCANNER_AUTH=credential-sensitive-suffix
`)

	_, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
	want := `User-defined scanner my-scanner in profile review has an invalid secretEnv entry "SCANNER_AUTH"; declare bare variable names and set values in the environment, not inline`
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
	if err != nil && strings.Contains(err.Error(), "credential-sensitive-suffix") {
		t.Fatalf("error leaked the inline secretEnv value: %v", err)
	}
}

func TestResolveArgsAllowsBareUserDefinedScannerEnvName(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: my-scanner
        command: my-scanner {{target}}
        env:
          - API_TOKEN
`)

	if _, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir); err != nil {
		t.Fatalf("bare env name rejected: %v", err)
	}
}

func TestInvalidDeclaredEnvNameUsesPortableShellIdentifiers(t *testing.T) {
	for _, entry := range []string{"API_TOKEN", "_PRIVATE", "token2", "a", "_"} {
		if bad := invalidDeclaredEnvName([]string{entry}); bad != "" {
			t.Errorf("valid shell variable name %q rejected as %q", entry, bad)
		}
	}

	tests := []struct {
		entry string
		want  string
	}{
		{entry: "2TOKEN", want: "2TOKEN"},
		{entry: "API-TOKEN", want: "API-TOKEN"},
		{entry: "API TOKEN", want: "API"},
		{entry: "API_TOKEN=value", want: "API_TOKEN"},
		{entry: "", want: "(empty)"},
	}
	for _, test := range tests {
		if bad := invalidDeclaredEnvName([]string{test.entry}); bad != test.want {
			t.Errorf("invalid shell variable name %q reported as %q, want %q", test.entry, bad, test.want)
		}
	}
}

func TestResolveArgsRejectsQuotedUserDefinedScannerTargetPlaceholder(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: my-scanner
        command: my-scanner "{{target}}"
`)

	_, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
	if err == nil || err.Error() != "User-defined scanner my-scanner in profile review must use {{target}} outside shell quotes" {
		t.Fatalf("err = %v", err)
	}
}

func TestResolveArgsAllowsApostropheInShellCommentBeforeTargetPlaceholder(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: my-scanner
        command: |-
          # don't quote the target here
          my-scanner {{target}}
`)

	if _, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir); err != nil {
		t.Fatal(err)
	}
}

func TestResolveArgsRejectsUserDefinedScannerWithoutTargetPlaceholder(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: my-scanner
        command: my-scanner --scan
`)

	_, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
	want := "User-defined scanner my-scanner in profile review must include an active {{target}} placeholder outside shell quotes and comments so the scanner receives the target"
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
}

func TestResolveArgsRejectsUserDefinedScannerWithOnlyCommentedTargetPlaceholder(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: my-scanner
        command: |-
          # scans {{target}}
          my-scanner --scan
`)

	_, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
	want := "User-defined scanner my-scanner in profile review must include an active {{target}} placeholder outside shell quotes and comments so the scanner receives the target"
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
}

func TestResolveArgsSupportsAliasedScannerEntries(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  templates:
    scanners:
      - &builtin agentverus
      - &custom
        id: my-scanner
        command: my-scanner {{target}}
  review:
    scanners:
      - *builtin
      - *custom
`)

	opts, err := ResolveArgs([]string{"./skill", "--config", config, "--profile", "review"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(opts.Scanners, ","); got != "agentverus,my-scanner" {
		t.Fatalf("scanners = %q", got)
	}
}

func TestUserDefinedScannerRunsThroughDockerAndPreservesRawJSON(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "skill")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: fixture-scanner
        command: fixture-scan --json {{target}}
`)
	opts, err := ResolveArgs([]string{target, "--config", config, "--profile", "review"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	adapter, ok := opts.ScannerRegistry.Adapter("fixture-scanner")
	if !ok || !adapter.SupportsTargetKind("skill") || !adapter.SupportsTargetKind("url") || adapter.SupportsTargetKind("plugin") {
		t.Fatalf("default target support is incorrect: adapter=%#v ok=%v", adapter, ok)
	}
	commandRunner := &profileCommandRunner{stdout: `{"scanner":"fixture","findings":[]}`}
	artifact, err := runner.Run(opts, runner.RunContext{
		Env:                map[string]string{},
		HostCommandRunner:  commandRunner,
		DockerAvailability: func() error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	result := artifact.Scanners["fixture-scanner"]
	if result.Status != "completed" {
		t.Fatalf("result = %#v", result)
	}
	if !bytes.Equal(result.Raw, []byte(`{"scanner":"fixture","findings":[]}`)) {
		t.Fatalf("raw = %s", result.Raw)
	}
	if commandRunner.command != "docker" {
		t.Fatalf("command = %q", commandRunner.command)
	}
	joined := strings.Join(commandRunner.args, " ")
	if !strings.Contains(joined, "fixture-scan --json") || !strings.Contains(joined, target) || strings.Contains(joined, "{{target}}") {
		t.Fatalf("docker args = %#v", commandRunner.args)
	}
}

func TestUserDefinedScannerRequiresDockerBeforeExecution(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "skill")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: fixture-scanner
        command: fixture-scan {{target}}
`)
	opts, err := ResolveArgs([]string{target, "--config", config, "--profile", "review"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	commandRunner := &profileCommandRunner{stdout: `{}`}
	dockerErr := errors.New("docker probe failed")
	_, err = runner.Run(opts, runner.RunContext{
		Env: map[string]string{}, HostCommandRunner: commandRunner,
		DockerAvailability: func() error { return dockerErr },
	})
	if !errors.Is(err, dockerErr) {
		t.Fatalf("err = %v", err)
	}
	if len(commandRunner.calls) != 0 {
		t.Fatalf("scanner executed before Docker gating: %#v", commandRunner.calls)
	}
}

func TestUserDefinedScannerRegistrySurvivesDiscoveredTargetBatch(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	writeFile(t, filepath.Join(dir, "skills", "alpha", "SKILL.md"), "# Alpha\n")
	writeFile(t, filepath.Join(dir, "skills", "beta", "SKILL.md"), "# Beta\n")
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: fixture-scanner
        command: fixture-scan {{target}}
`)
	opts, err := ResolveArgs([]string{"--config", config, "--profile", "review"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	commandRunner := &profileCommandRunner{stdout: `{}`}
	result, err := runner.RunTargets(opts, runner.RunContext{
		Env: map[string]string{}, CommandRunner: commandRunner,
	}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if result.Batch == nil || len(result.Batch.Runs) != 2 || len(commandRunner.calls) != 2 {
		t.Fatalf("batch = %#v calls = %#v", result.Batch, commandRunner.calls)
	}
	for _, run := range result.Batch.Runs {
		if run.Scanners["fixture-scanner"].Status != "completed" {
			t.Fatalf("run = %#v", run)
		}
	}
}

func TestUserDefinedScannerRegistriesStayIsolatedAcrossProfileBatch(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "skill")
	writeFile(t, filepath.Join(target, "SKILL.md"), "# Demo\n")
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  alpha:
    scanners:
      - id: fixture-scanner
        command: alpha-scan {{target}}
        gate:
          blockOnExitCode: 3
  beta:
    scanners:
      - id: fixture-scanner
        command: beta-scan {{target}}
        gate:
          warnOnExitCode: nonzero
`)
	resolved, err := ResolveRunSet([]string{target, "--config", config}, dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, opts := range resolved.Options {
		policy := opts.GateRules["fixture-scanner"]
		switch opts.Profile {
		case "alpha":
			if policy.BlockOnExitCode == nil || !reflect.DeepEqual(policy.BlockOnExitCode.Codes, []int{3}) {
				t.Fatalf("alpha gate policy = %#v", policy)
			}
		case "beta":
			if policy.WarnOnExitCode == nil || !policy.WarnOnExitCode.Nonzero {
				t.Fatalf("beta gate policy = %#v", policy)
			}
		default:
			t.Fatalf("unexpected profile %q", opts.Profile)
		}
	}
	commandRunner := &profileCommandRunner{stdout: `{}`}
	batch, err := runner.RunProfileBatch(resolved.Options, runner.RunContext{
		Env: map[string]string{}, CommandRunner: commandRunner,
	}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Runs) != 2 || len(commandRunner.calls) != 2 {
		t.Fatalf("batch = %#v calls = %#v", batch, commandRunner.calls)
	}
	joined := strings.Join([]string{
		strings.Join(commandRunner.calls[0].args, " "),
		strings.Join(commandRunner.calls[1].args, " "),
	}, "\n")
	if !strings.Contains(joined, "alpha-scan") || !strings.Contains(joined, "beta-scan") {
		t.Fatalf("profile registries were not isolated: %s", joined)
	}
}

func TestUserDefinedScannerMissingEnvFailsBeforeExecution(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "skill")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: credentialed-scanner
        command: credentialed-scan {{target}}
        env:
          - MY_SCANNER_TOKEN
`)
	opts, err := ResolveArgs([]string{target, "--config", config, "--profile", "review"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	commandRunner := &profileCommandRunner{stdout: `{}`}
	_, err = runner.Run(opts, runner.RunContext{
		Env:                map[string]string{},
		HostCommandRunner:  commandRunner,
		DockerAvailability: func() error { return nil },
	})
	if err == nil || !strings.Contains(err.Error(), "MY_SCANNER_TOKEN") {
		t.Fatalf("err = %v", err)
	}
	if commandRunner.command != "" {
		t.Fatalf("scanner executed before env validation: %q %#v", commandRunner.command, commandRunner.args)
	}
}

func TestUserDefinedScannerEnvIsAllowlistedAndRecordedByPresenceOnly(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "skill")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: credentialed-scanner
        command: credentialed-scan {{target}}
        env:
          - MY_SCANNER_TOKEN
`)
	opts, err := ResolveArgs([]string{target, "--config", config, "--profile", "review"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	commandRunner := &profileCommandRunner{stdout: `{}`}
	missingBatch, err := runner.RunProfileBatch([]runner.Options{opts}, runner.RunContext{
		Env: map[string]string{}, CommandRunner: commandRunner,
	}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if missingBatch.Env["MY_SCANNER_TOKEN"] != "missing" || len(missingBatch.Errors) != 1 {
		t.Fatalf("missing batch = %#v", missingBatch)
	}
	if len(commandRunner.calls) != 0 {
		t.Fatalf("scanner executed with missing env: %#v", commandRunner.calls)
	}

	const envValue = "test-value-123"
	artifact, err := runner.Run(opts, runner.RunContext{
		Env:                map[string]string{"MY_SCANNER_TOKEN": envValue},
		HostCommandRunner:  commandRunner,
		DockerAvailability: func() error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if artifact.Env["MY_SCANNER_TOKEN"] != "present" {
		t.Fatalf("env = %#v", artifact.Env)
	}
	encoded, err := json.Marshal(artifact)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(envValue)) {
		t.Fatalf("artifact leaked env value: %s", encoded)
	}
	joined := strings.Join(commandRunner.args, "\x00")
	if !strings.Contains(joined, "\x00-e\x00MY_SCANNER_TOKEN\x00") {
		t.Fatalf("docker args missing env allowlist name: %#v", commandRunner.args)
	}
	if strings.Contains(joined, envValue) {
		t.Fatalf("docker args leaked env value: %#v", commandRunner.args)
	}
}

func TestUserDefinedPluginScannerSkipsSkillTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "skill")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  review:
    scanners:
      - id: plugin-scanner
        command: plugin-scan {{target}}
        env:
          - PLUGIN_SCANNER_TOKEN
        targets:
          - plugin
        gate:
          blockOnExitCode: nonzero
`)
	opts, err := ResolveArgs([]string{target, "--config", config, "--profile", "review"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	commandRunner := &profileCommandRunner{stdout: `{}`}
	dockerChecked := false
	artifact, err := runner.Run(opts, runner.RunContext{
		Env:               map[string]string{},
		HostCommandRunner: commandRunner,
		DockerAvailability: func() error {
			dockerChecked = true
			return errors.New("Docker should not be required")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	result := artifact.Scanners["plugin-scanner"]
	if result.Status != "skipped" || !strings.Contains(result.Error, "does not support skill targets") {
		t.Fatalf("result = %#v", result)
	}
	if artifact.Gate != "pass" || len(artifact.GateRules) != 0 {
		t.Fatalf("gate = %q, rules = %#v", artifact.Gate, artifact.GateRules)
	}
	if commandRunner.command != "" {
		t.Fatalf("unsupported scanner executed: %q %#v", commandRunner.command, commandRunner.args)
	}
	if dockerChecked {
		t.Fatal("Docker availability was checked for a scanner that can only skip")
	}
}

func TestResolveArgsRejectsProfileWithoutScannersUnlessCLIOverrides(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
profiles:
  empty:
    json: true
`)

	_, err := ResolveArgs([]string{"./skill", "--profile", "empty", "--discover-config"}, dir)
	if err == nil || err.Error() != "Profile empty must include at least one scanner or use --scanner" {
		t.Fatalf("err = %v", err)
	}

	opts, err := ResolveArgs([]string{"./skill", "--profile", "empty", "--scanner", "agentverus", "--discover-config"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(opts.Scanners, ","); got != "agentverus" {
		t.Fatalf("scanners = %q", got)
	}
}

func writeFile(t *testing.T, path string, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

type profileCommandRunner struct {
	command string
	args    []string
	calls   []profileCommandCall
	stdout  string
}

type profileCommandCall struct {
	command string
	args    []string
}

func (commandRunner *profileCommandRunner) Run(command string, args []string, _ string, _ time.Duration) (runner.CommandOutput, error) {
	commandRunner.command = command
	commandRunner.args = append([]string(nil), args...)
	commandRunner.calls = append(commandRunner.calls, profileCommandCall{
		command: command,
		args:    append([]string(nil), args...),
	})
	return runner.CommandOutput{Stdout: commandRunner.stdout}, nil
}

func TestResolveScannerEnvDefaults(t *testing.T) {
	for _, profile := range []string{"clawhub", "clawhub-aig"} {
		opts, err := ResolveArgs([]string{"./skill", "--profile", profile}, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if opts.ScannerEnvDefaults["SKILLSPECTOR_MODEL"] != "gpt-6.1-sol" || opts.ScannerEnvDefaults["REASONING_EFFORT"] != "medium" {
			t.Fatalf("defaults = %v", opts.ScannerEnvDefaults)
		}
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, ".clawscan.yml"), "version: 1\nprofiles:\n  clawhub:\n    scanners: [agentverus]\n")
	opts, err := ResolveArgs([]string{"./skill", "--profile", "clawhub", "--discover-config"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(opts.ScannerEnvDefaults) != 0 {
		t.Fatalf("shadow profile inherited production defaults: %v", opts.ScannerEnvDefaults)
	}
}

func TestProfileRejectsSecretEnvDefaults(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, ".clawscan.yml"), "version: 1\nprofiles:\n  review:\n    scanners: [skillspector]\n    scannerEnvDefaults:\n      OPENAI_API_KEY: fixture\n")
	_, err := ResolveArgs([]string{"./skill", "--profile", "review", "--discover-config"}, dir)
	if err == nil || !strings.Contains(err.Error(), "credentials belong in the environment") {
		t.Fatalf("err = %v", err)
	}
}

func TestClawHubProfileSelectsAIGMCPForPluginTargets(t *testing.T) {
	dir := t.TempDir()
	opts, err := ResolveArgs([]string{"./plugin", "--profile", "clawhub"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(opts.PluginScanners, ","); got != "aig-mcp" {
		t.Fatalf("plugin scanners = %q", got)
	}
	opts, err = ResolveArgs([]string{"./plugin", "--profile", "clawhub", "--scanner", "skillspector"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(opts.PluginScanners) != 0 || strings.Join(opts.Scanners, ",") != "skillspector" {
		t.Fatalf("explicit --scanner must replace both lists: scanners=%v plugin=%v", opts.Scanners, opts.PluginScanners)
	}
}

func TestProfilePluginScannersRejectUnknownOrSkillOnlyScanners(t *testing.T) {
	for _, test := range []struct {
		list string
		want string
	}{
		{list: "[nope]", want: "pluginScanners must name built-in scanners; unknown scanner: nope"},
		{list: "[aig]", want: "pluginScanners lists aig, which does not support plugin targets"},
		{list: "[aig-mcp, aig-mcp]", want: "Duplicate plugin scanner in profile local: aig-mcp"},
	} {
		dir := t.TempDir()
		config := filepath.Join(dir, ".clawscan.yml")
		if err := os.WriteFile(config, []byte("version: 1\nprofiles:\n  local:\n    scanners: [skillspector]\n    pluginScanners: "+test.list+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := ResolveArgs([]string{"./plugin", "--profile", "local", "--config", config}, dir)
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatalf("%s: err = %v", test.list, err)
		}
	}
}

func TestClawHubProfileAttachesPluginOnlyScannerResults(t *testing.T) {
	dir := t.TempDir()
	opts, err := ResolveArgs([]string{"./plugin", "--profile", "clawhub", "--scanner-result", "aig-mcp=/tmp/aig-mcp.json"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := opts.ScannerResultPaths["aig-mcp"]; got != "/tmp/aig-mcp.json" || strings.Join(opts.PluginScanners, ",") != "aig-mcp" {
		t.Fatalf("results = %v plugin scanners = %v", opts.ScannerResultPaths, opts.PluginScanners)
	}
	_, err = ResolveArgs([]string{"./plugin", "--profile", "clawhub", "--scanner", "skillspector", "--scanner-result", "aig-mcp=/tmp/aig-mcp.json"}, dir)
	if err == nil || !strings.Contains(err.Error(), "Scanner result provided for unrequested scanner: aig-mcp") {
		t.Fatalf("explicit --scanner must still reject other results: %v", err)
	}
}

func TestResolveArgsSupportsAppleSandboxConfig(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".clawscan.yml")
	writeFile(t, config, `version: 1
sandbox:
  mode: apple
profiles:
  review:
    scanners: [agentverus]
`)
	opts, err := ResolveArgs([]string{"./skill", "--profile", "review", "--discover-config"}, dir)
	if err != nil || opts.Sandbox.Mode != runner.SandboxModeApple {
		t.Fatalf("Apple profile selection: mode=%q err=%v", opts.Sandbox.Mode, err)
	}
	opts, err = ResolveArgs([]string{"./skill", "--profile", "review", "--discover-config", "--sandbox", "docker"}, dir)
	if err != nil || opts.Sandbox.Mode != runner.SandboxModeDocker {
		t.Fatalf("explicit CLI selection must win: mode=%q err=%v", opts.Sandbox.Mode, err)
	}
}
