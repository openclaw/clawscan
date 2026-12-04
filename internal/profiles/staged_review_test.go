package profiles

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openclaw/clawscan/internal/runner"
)

func TestClawHubJudgeDeclaresItsInputLimitAndStagesWithTheSameConfinement(t *testing.T) {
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
			staged := judge.StagedReview
			if staged == nil {
				t.Fatal("clawhub judge has no staged review")
			}
			// The review command is the verdict command with only its prompt
			// and output schema swapped: identical model, sandbox, disabled
			// tools, provider routing and ephemeral session.
			swapped := strings.NewReplacer(
				"{{ output_schema:clawhub/evidence-review.schema.json }}", "{{ output_schema:clawhub/evidence-judge.schema.json }}",
				"{{ prompt:clawhub/evidence-review.md }}", "{{ prompt:clawhub/evidence-judge.md }}",
			).Replace(staged.Command)
			if swapped != judge.Command || swapped == staged.Command {
				t.Fatalf("review command differs from the verdict command beyond prompt and schema:\nreview:  %s\nverdict: %s", staged.Command, judge.Command)
			}
			want := map[string]string{"skillspector": "issues", "aig": "runs.*.results", "aig-mcp": "runs.*.results"}
			if len(staged.Items) != len(want) {
				t.Fatalf("items = %+v", staged.Items)
			}
			for _, item := range staged.Items {
				if want[item.Scanner] != item.Path || item.GroupBy == "" || len(item.Manifest) == 0 {
					t.Fatalf("item spec = %+v", item)
				}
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
	for _, test := range []struct {
		name  string
		judge string
		want  string
	}{
		{name: "no_limit_dimension", judge: "      inputLimit: {maxChars: 0}\n", want: "must set a positive maxChars or maxEstimatedTokens"},
		{name: "staged_without_limit", judge: "      evidenceOnly: true\n      stagedReview:\n        command: review {{ prompt:review.md }}\n", want: "requires evidenceOnly: true and an inputLimit"},
		{name: "staged_without_evidence_only", judge: "      inputLimit: {maxChars: 10}\n      stagedReview:\n        command: review {{ prompt:review.md }}\n", want: "requires evidenceOnly: true and an inputLimit"},
		{name: "staged_without_prompt", judge: "      evidenceOnly: true\n      inputLimit: {maxChars: 10}\n      stagedReview:\n        command: review\n", want: "must render its prompt"},
		{name: "item_without_path", judge: "      evidenceOnly: true\n      inputLimit: {maxChars: 10}\n      stagedReview:\n        command: review {{ prompt:review.md }}\n        items:\n          - scanner: skillspector\n", want: "need a scanner and a path"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			config := filepath.Join(dir, "config.yml")
			writeFile(t, config, "version: 1\nprofiles:\n  review:\n    scanners: [skillspector]\n    judge:\n      command: judge {{ prompt:judge.md }}\n"+test.judge)
			_, err := ResolveArgs([]string{"./skill", "--config", config}, dir)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("err = %v, want %q", err, test.want)
			}
		})
	}
}
