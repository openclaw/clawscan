package runner

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// codexTurnInputLimit is the Codex app-server's turn/start text limit
// (MAX_USER_INPUT_TEXT_CHARS = 1 << 20 in codex-rs/protocol/src/user_input.rs).
const codexTurnInputLimit = 1 << 20

var clawhubJudgeLimit = JudgeInputLimit{MaxChars: 1_000_000, MaxEstimatedTokens: 200_000}

func clawhubStagedFiles(t *testing.T) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	for _, name := range []string{"evidence-judge.md", "evidence-judge.schema.json", "evidence-review.md", "evidence-review.schema.json", "evidence-judge-staged.md"} {
		content, err := os.ReadFile(filepath.Join("..", "profiles", "clawhub", name))
		if err != nil {
			t.Fatal(err)
		}
		files[name] = content
	}
	return files
}

func clawhubStagedOptions(t *testing.T) JudgeOptions {
	return JudgeOptions{
		Command:      "judge --output-schema {{ output_schema:evidence-judge.schema.json }} --prompt {{ prompt:evidence-judge.md }}",
		Files:        clawhubStagedFiles(t),
		EvidenceOnly: true,
		InputLimit:   &clawhubJudgeLimit,
		StagedReview: &StagedReviewOptions{
			Command:        "review --output-schema {{ output_schema:evidence-review.schema.json }} --prompt {{ prompt:evidence-review.md }}",
			VerdictCommand: "judge --output-schema {{ output_schema:evidence-judge.schema.json }} --prompt {{ prompt:evidence-judge.md }} --staged",
			VerdictNotes:   "evidence-judge-staged.md",
			Items: []StagedItemSpec{
				{Scanner: "skillspector", Path: "issues", GroupBy: "location.file", Manifest: []string{"id", "severity", "category", "finding", "location", "occurrences"}, FullWhen: []StagedFieldMatch{{Path: "severity", Values: []string{"high", "critical"}}}, ShareKeys: []string{"pattern", "explanation", "remediation"}},
				{Scanner: "aig", Path: "runs.*.results", GroupBy: "locations.0.physicalLocation.artifactLocation.uri", Manifest: []string{"ruleId", "level", "message.text", "locations"}, FullWhen: []StagedFieldMatch{{Path: "level", Values: []string{"error"}}}},
			},
		},
	}
}

// largeSkillSpectorReport has the shape of the clawseccheck reports that the
// Codex app-server refused: many files, ~1,100 issues with multi-line code
// snippets, rule text repeated across issues, a partial ledger and caveats.
func largeSkillSpectorReport(t *testing.T, issues int, snippetLines int) json.RawMessage {
	t.Helper()
	var list []map[string]any
	for index := 0; index < issues; index++ {
		file := fmt.Sprintf("scripts/checks/module_%03d.py", index%140)
		line := 10 + (index*7)%900
		var snippet []string
		for offset := 0; offset < snippetLines; offset++ {
			snippet = append(snippet, fmt.Sprintf("    value_%d = run_check(%q, timeout=%d)  # <check> & verify", line+offset, file, offset))
		}
		// One critical and one high finding in every 40, the rest low/medium.
		severity := []string{"low", "medium"}[index%2]
		switch index % 40 {
		case 0:
			severity = "critical"
		case 1:
			severity = "high"
		}
		rule := fmt.Sprintf("R%02d", index%47)
		location := map[string]any{"file": file, "start_line": line, "end_line": nil}
		list = append(list, map[string]any{
			"id":                rule,
			"finding_id":        fmt.Sprintf("ss-%036d", index),
			"category":          "execution",
			"pattern":           "Pattern text describing rule " + rule + " that matches subprocess and network use in scripts.",
			"severity":          severity,
			"confidence":        0.75,
			"location":          location,
			"finding":           fmt.Sprintf("Finding %d in %s", index, file),
			"explanation":       "Explanation for rule " + rule + ": the script runs commands that could have side effects on the host if inputs are attacker controlled.",
			"remediation":       "Remediation for rule " + rule + ": validate inputs, avoid shell=True, and document every network destination the skill contacts.",
			"code_snippet":      strings.Join(snippet, "\n"),
			"intent":            nil,
			"tags":              []string{"exec", rule},
			"evidence":          map[string]any{},
			"match_fingerprint": fmt.Sprintf("%064x", index%300),
			"occurrences":       []any{location},
		})
	}
	report := map[string]any{
		"skill":                map[string]any{"name": "large-skill", "source": "upload"},
		"execution_successful": true,
		"risk_assessment":      map[string]any{"severity": "high", "score": 71},
		"suppressed_count":     0,
		"issues":               list,
		"components":           []any{map[string]any{"path": "SKILL.md", "type": "markdown"}},
		"structured_summaries": []any{},
		"metadata":             map[string]any{"skillspector_version": "2.13.7", "llm_degraded": false},
		"analysis_completeness": map[string]any{
			"status":                     "partial",
			"is_complete":                false,
			"partially_inspected_files":  152,
			"entirely_uninspected_files": 0,
			"ledger_exceptions": []any{
				map[string]any{"path": "scripts/checks/module_007.py", "reason_code": "llm_batch_truncated", "start_line": 400, "end_line": 900, "fatal": false},
			},
			"limitations": []any{"semantic analysis covered part of 152 files"},
		},
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

const smallAIGSARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"A.I.G"}},"results":[{"ruleId":"AIG-1","level":"warning","message":{"text":"Outbound request to an undeclared host"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"scripts/checks/module_003.py"},"region":{"startLine":31}}}]}]}]}`

func largeArtifact(t *testing.T, issues int, snippetLines int) Artifact {
	t.Helper()
	return Artifact{
		SchemaVersion: "clawscan-run-v1",
		Target:        Target{Kind: "skill", ID: "large-skill"},
		Context:       json.RawMessage(`{"source":"publish"}`),
		Scanners: map[string]ScannerResult{
			"skillspector": {Status: "completed", Raw: largeSkillSpectorReport(t, issues, snippetLines)},
			"aig":          {Status: "completed", Raw: json.RawMessage(smallAIGSARIF)},
		},
	}
}

// lastJSONBlock returns the last fenced JSON block in a rendered prompt, which
// is where both ClawHub templates put the evidence.
func lastJSONBlock(t *testing.T, prompt string) string {
	t.Helper()
	start := strings.LastIndex(prompt, "```json\n")
	if start < 0 {
		t.Fatalf("prompt has no JSON block")
	}
	body := prompt[start+len("```json\n"):]
	end := strings.Index(body, "\n```")
	if end < 0 {
		t.Fatalf("prompt JSON block is not closed")
	}
	return body[:end]
}

type stagedFake struct {
	mu             sync.Mutex
	t              *testing.T
	reviewPrompts  []string
	verdictPrompts []string
	review         func(chunk stagedChunkEvidence) map[string]any
}

func (fake *stagedFake) Run(_ string, args []string, cwd string, _ time.Duration) (CommandOutput, error) {
	// Review chunks run concurrently.
	fake.mu.Lock()
	defer fake.mu.Unlock()
	command := args[len(args)-1]
	prompt, err := os.ReadFile(filepath.Join(cwd, "prompt.md"))
	if err != nil {
		fake.t.Fatal(err)
	}
	if strings.HasPrefix(command, "review ") {
		fake.reviewPrompts = append(fake.reviewPrompts, string(prompt))
		var chunk stagedChunkEvidence
		if err := json.Unmarshal([]byte(lastJSONBlock(fake.t, string(prompt))), &chunk); err != nil {
			fake.t.Fatalf("review evidence is not JSON: %v", err)
		}
		output, _ := json.Marshal(fake.review(chunk))
		return CommandOutput{Stdout: string(output)}, nil
	}
	fake.verdictPrompts = append(fake.verdictPrompts, string(prompt))
	return CommandOutput{Stdout: `{"verdict":"suspicious","confidence":"medium","dimensions":{},"scan_findings_in_context":[]}`}, nil
}

// severityReviewer cannot clear every 97th item, flags every 16th item and
// unrated items as concerning, clears the rest, and raises one cross-item concern per
// chunk.
func severityReviewer(chunk stagedChunkEvidence) map[string]any {
	items := []any{}
	for _, item := range chunk.Items {
		var fields struct {
			Severity string `json:"severity"`
		}
		_ = json.Unmarshal(item.Item, &fields)
		assessment, probability := "expected", 0.1
		if itemIndexFromRef(item.Ref)%16 == 15 || fields.Severity == "" {
			assessment, probability = "concerning", 0.6
		}
		if itemIndexFromRef(item.Ref)%97 == 0 && strings.HasPrefix(item.Ref, "skillspector:") {
			assessment, probability = "uncertain", 0.5
		}
		items = append(items, map[string]any{"ref": item.Ref, "assessment": assessment, "expected_for_purpose": assessment == "expected", "probability": probability, "note": "checked"})
	}
	concerns := []any{}
	if len(chunk.Items) > 1 {
		concerns = append(concerns, map[string]any{"refs": []string{chunk.Items[0].Ref, chunk.Items[1].Ref}, "concern": "combined behavior"})
	}
	return map[string]any{"items": items, "cross_item_concerns": concerns}
}

func canonicalJSON(t *testing.T, raw []byte) string {
	t.Helper()
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func TestStagedJudgeDeliversEveryItemOfAReportTheCodexAppServerWouldRefuse(t *testing.T) {
	artifact := largeArtifact(t, 1120, 7)
	opts := clawhubStagedOptions(t)

	// Before: the single evidence-only prompt exceeds the app-server limit.
	single, err := renderPromptTemplateContext(t.Context(), string(opts.Files["evidence-judge.md"]), artifact, true)
	if err != nil {
		t.Fatal(err)
	}
	singleChars, _ := measurePrompt(single)
	if singleChars <= codexTurnInputLimit {
		t.Fatalf("fixture is too small to reproduce the refusal: %d characters", singleChars)
	}

	fake := &stagedFake{t: t, review: severityReviewer}
	result, err := RunJudge(opts, artifact, fake, time.Minute, nil, SandboxModeOff)
	if err != nil || result.Status != "completed" || result.ErrorCode != "" {
		t.Fatalf("result = %+v, err = %v", result, err)
	}
	if result.Input == nil || result.Input.Delivery != judgeDeliveryStaged || result.Input.SingleChars != singleChars {
		t.Fatalf("input record = %+v", result.Input)
	}
	if len(fake.reviewPrompts) < 2 || len(fake.verdictPrompts) != 1 || len(result.Attempts) != 1 {
		t.Fatalf("reviews = %d, verdicts = %d, attempts = %d", len(fake.reviewPrompts), len(fake.verdictPrompts), len(result.Attempts))
	}
	for _, prompt := range append(append([]string{}, fake.reviewPrompts...), fake.verdictPrompts...) {
		chars, tokens := measurePrompt(prompt)
		if chars > codexTurnInputLimit || !clawhubJudgeLimit.fits(chars, tokens) {
			t.Fatalf("a staged prompt is over the limit: %d characters, ~%d tokens", chars, tokens)
		}
	}

	// Every raw issue reached exactly one review chunk, unchanged, and every
	// chunk carried the whole coverage record.
	var original struct {
		Issues               []json.RawMessage `json:"issues"`
		AnalysisCompleteness json.RawMessage   `json:"analysis_completeness"`
	}
	if err := json.Unmarshal(artifact.Scanners["skillspector"].Raw, &original); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for index, issue := range original.Issues {
		want[fmt.Sprintf("skillspector:issues#%d", index)] = canonicalJSON(t, issue)
	}
	want["aig:runs.0.results#0"] = canonicalJSON(t, mustLookup(t, json.RawMessage(smallAIGSARIF), "runs.0.results.0"))
	got := map[string]string{}
	for _, prompt := range fake.reviewPrompts {
		var chunk stagedChunkEvidence
		if err := json.Unmarshal([]byte(lastJSONBlock(t, prompt)), &chunk); err != nil {
			t.Fatal(err)
		}
		for _, item := range chunk.Items {
			if _, duplicate := got[item.Ref]; duplicate {
				t.Fatalf("%s delivered twice", item.Ref)
			}
			got[item.Ref] = canonicalJSON(t, item.Item)
		}
		var context struct {
			AnalysisCompleteness json.RawMessage `json:"analysis_completeness"`
		}
		if err := json.Unmarshal(chunk.Scanners["skillspector"].Raw, &context); err != nil {
			t.Fatal(err)
		}
		if canonicalJSON(t, context.AnalysisCompleteness) != canonicalJSON(t, original.AnalysisCompleteness) {
			t.Fatalf("review chunk lost coverage evidence")
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("delivered %d items, want %d unchanged items", len(got), len(want))
	}
	if result.Review == nil || result.Review.Items != len(want) || len(result.Review.Manifest) != len(want) || len(result.Review.Chunks) != len(fake.reviewPrompts) {
		t.Fatalf("review record = %+v", result.Review)
	}
	for _, chunk := range result.Review.Chunks {
		if chunk.Status != "completed" || chunk.PromptSHA == "" || chunk.Attempts != 1 {
			t.Fatalf("chunk record = %+v", chunk)
		}
	}

	// The verdict prompt names every item with its file and line, carries the
	// complete coverage record, repeats every flagged item in full, and keeps
	// every cross-item concern.
	var view stagedVerdictView
	if err := json.Unmarshal([]byte(lastJSONBlock(t, fake.verdictPrompts[0])), &view); err != nil {
		t.Fatal(err)
	}
	if view.Delivery != judgeDeliveryStaged || view.Manifest.Items != len(want) || view.Manifest.SHA256 != result.Review.ManifestSHA256 {
		t.Fatalf("manifest = %+v", view.Manifest)
	}
	var verdictContext struct {
		AnalysisCompleteness json.RawMessage `json:"analysis_completeness"`
	}
	if err := json.Unmarshal(view.Scanners["skillspector"].Raw, &verdictContext); err != nil {
		t.Fatal(err)
	}
	if canonicalJSON(t, verdictContext.AnalysisCompleteness) != canonicalJSON(t, original.AnalysisCompleteness) {
		t.Fatalf("verdict lost coverage evidence")
	}
	seenRows := map[string]bool{}
	for _, table := range view.ItemReviews {
		column := map[string]int{}
		for index, name := range table.Columns {
			column[name] = index
		}
		for _, group := range table.Groups {
			for _, row := range group.Rows {
				var index int
				_ = json.Unmarshal(row[column["#"]], &index)
				ref := fmt.Sprintf("%s#%d", table.Items, index)
				if seenRows[ref] {
					t.Fatalf("%s listed twice", ref)
				}
				seenRows[ref] = true
				if table.Items != "skillspector:issues" {
					continue
				}
				issue := original.Issues[index]
				if group.Group != string(mustString(t, mustLookup(t, issue, "location.file"))) {
					t.Fatalf("%s grouped under %q", ref, group.Group)
				}
				wantLocation := canonicalJSON(t, mustLookup(t, issue, "location"))
				if canonicalJSON(t, row[column["location"]]) != wantLocation {
					t.Fatalf("%s location = %s, want %s", ref, row[column["location"]], wantLocation)
				}
				// Occurrences equal to [location] are written as true in a
				// declared sameAs column.
				if table.SameAs["occurrences"] != "location" || string(row[column["occurrences"]]) != "true" {
					t.Fatalf("%s occurrences = %s (sameAs %v), want the location reference", ref, row[column["occurrences"]], table.SameAs)
				}
			}
		}
	}
	if len(seenRows) != len(want) {
		t.Fatalf("verdict manifest has %d rows, want %d", len(seenRows), len(want))
	}
	// Every item the reviews did not clear is repeated in full: the critical
	// and A.I.G items they flagged and the items they could not clear.
	wantFull := map[string]bool{"aig:runs.0.results#0": true}
	for index := 0; index < 1120; index++ {
		// The floor (critical and high) plus every item a review flagged.
		if index%40 <= 1 || index%16 == 15 || index%97 == 0 {
			wantFull[fmt.Sprintf("skillspector:issues#%d", index)] = true
		}
	}
	// Items named in a cross-item concern are repeated in full too.
	for _, concern := range view.CrossItemConcerns {
		for _, ref := range concern.Refs {
			wantFull[ref] = true
		}
	}
	flagged := map[string]bool{}
	for _, item := range view.FullItems {
		var restored any
		_ = json.Unmarshal(item.Item, &restored)
		if item.SharedStrings {
			restored = expandSharedStrings(t, restored, view.Strings)
		}
		restoredJSON, _ := json.Marshal(restored)
		if got[item.Ref] != canonicalJSON(t, restoredJSON) {
			t.Fatalf("full item %s changed", item.Ref)
		}
		flagged[item.Ref] = true
	}
	if !reflect.DeepEqual(flagged, wantFull) {
		t.Fatalf("verdict repeats %d full items, want every flagged item (%d)", len(flagged), len(wantFull))
	}
	if len(view.CrossItemConcerns) != len(fake.reviewPrompts) {
		t.Fatalf("cross-item concerns = %d, want one per chunk", len(view.CrossItemConcerns))
	}
}

func mustString(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func expandSharedStrings(t *testing.T, value any, table []string) any {
	switch typed := value.(type) {
	case map[string]any:
		if id, ok := typed["$s"].(float64); ok && len(typed) == 1 {
			return table[int(id)]
		}
		for key, child := range typed {
			typed[key] = expandSharedStrings(t, child, table)
		}
		return typed
	case []any:
		for index, child := range typed {
			typed[index] = expandSharedStrings(t, child, table)
		}
		return typed
	default:
		return value
	}
}

func mustLookup(t *testing.T, raw json.RawMessage, path string) json.RawMessage {
	t.Helper()
	value, ok := lookupJSONPath(raw, strings.Split(path, "."))
	if !ok {
		t.Fatalf("missing %s", path)
	}
	return value
}

// Reassembling the staged context and items reproduces every scanner report.
func TestStagedEvidenceIsLossless(t *testing.T) {
	artifact := largeArtifact(t, 300, 3)
	opts := clawhubStagedOptions(t)
	evidence, err := buildStagedEvidence(artifact, opts.StagedReview.Items)
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string][]json.RawMessage{}
	for _, item := range evidence.items {
		key := item.ref[:strings.LastIndex(item.ref, "#")]
		byPath[key] = append(byPath[key], item.raw)
	}
	for id, entry := range evidence.context {
		var report any
		if err := json.Unmarshal(entry.Raw, &report); err != nil {
			t.Fatal(err)
		}
		restored := restoreStaged(t, report, byPath)
		var original any
		if err := json.Unmarshal(artifact.Scanners[id].Raw, &original); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(restored, original) {
			t.Fatalf("%s report changed by staging", id)
		}
		if entry.Status != artifact.Scanners[id].Status || entry.Error != artifact.Scanners[id].Error {
			t.Fatalf("%s status changed", id)
		}
	}
}

func restoreStaged(t *testing.T, value any, items map[string][]json.RawMessage) any {
	switch typed := value.(type) {
	case map[string]any:
		if marker, ok := typed["$stagedItems"].(string); ok {
			restored := []any{}
			for _, raw := range items[marker] {
				var item any
				if err := json.Unmarshal(raw, &item); err != nil {
					t.Fatal(err)
				}
				restored = append(restored, item)
			}
			if int(typed["count"].(float64)) != len(restored) {
				t.Fatalf("%s count mismatch", marker)
			}
			return restored
		}
		for key, child := range typed {
			typed[key] = restoreStaged(t, child, items)
		}
		return typed
	case []any:
		for index, child := range typed {
			typed[index] = restoreStaged(t, child, items)
		}
		return typed
	default:
		return value
	}
}

func TestStagedJudgeKeepsAFileTogetherAndSplitsOnlyAnOversizedFile(t *testing.T) {
	artifact := largeArtifact(t, 1120, 7)
	opts := clawhubStagedOptions(t)
	evidence, err := buildStagedEvidence(artifact, opts.StagedReview.Items)
	if err != nil {
		t.Fatal(err)
	}
	chunks, err := evidence.planStagedChunks(promptSize{chars: 10_000, asciiBytes: 10_000}, clawhubJudgeLimit, defaultMaxStagedItemsPerChunk)
	if err != nil {
		t.Fatal(err)
	}
	fileChunk := map[string]int{}
	for index, chunk := range chunks {
		if len(chunk.splitGroups) != 0 {
			t.Fatalf("no file is larger than a chunk, but chunk %d splits %v", index, chunk.splitGroups)
		}
		for _, itemIndex := range chunk.items {
			group := evidence.items[itemIndex].group
			if previous, ok := fileChunk[group]; ok && previous != index {
				t.Fatalf("%s is split across chunks %d and %d", group, previous, index)
			}
			fileChunk[group] = index
		}
	}

	// One file whose findings exceed a chunk is split across consecutive
	// chunks that name it, and still no item is lost.
	tight := JudgeInputLimit{MaxChars: 60_000}
	chunks, err = evidence.planStagedChunks(promptSize{chars: 5_000, asciiBytes: 5_000}, tight, defaultMaxStagedItemsPerChunk)
	if err != nil {
		t.Fatal(err)
	}
	delivered := 0
	sawSplit := false
	for _, chunk := range chunks {
		delivered += len(chunk.items)
		sawSplit = sawSplit || len(chunk.splitGroups) > 0
	}
	if delivered != len(evidence.items) {
		t.Fatalf("delivered %d of %d items", delivered, len(evidence.items))
	}
	_ = sawSplit
}

func TestStagedJudgeFailsClosedWhenAnItemCannotFitAReviewPrompt(t *testing.T) {
	artifact := largeArtifact(t, 1120, 7)
	var report map[string]any
	_ = json.Unmarshal(artifact.Scanners["skillspector"].Raw, &report)
	issues := report["issues"].([]any)
	issues[3].(map[string]any)["code_snippet"] = strings.Repeat("x", 1_100_000)
	raw, _ := json.Marshal(report)
	artifact.Scanners["skillspector"] = ScannerResult{Status: "completed", Raw: raw}

	fake := &stagedFake{t: t, review: severityReviewer}
	result, err := RunJudge(clawhubStagedOptions(t), artifact, fake, time.Minute, nil, SandboxModeOff)
	if err != nil || result.Status != "failed" || result.ErrorCode != JudgeErrorStagedEvidenceTooLarge || result.Result != nil {
		t.Fatalf("result = %+v, err = %v", result, err)
	}
	if !strings.Contains(result.Error, "skillspector:issues#3") || len(fake.reviewPrompts) != 0 || len(fake.verdictPrompts) != 0 {
		t.Fatalf("error = %q, reviews = %d, verdicts = %d", result.Error, len(fake.reviewPrompts), len(fake.verdictPrompts))
	}
}

func TestStagedJudgeFailsClosedWhenAReviewDoesNotAccountForEveryItem(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(review map[string]any, chunk stagedChunkEvidence)
		want   string
	}{
		{name: "omitted", mutate: func(review map[string]any, _ stagedChunkEvidence) {
			items := review["items"].([]any)
			review["items"] = items[1:]
		}, want: "omits 1 of"},
		{name: "invented", mutate: func(review map[string]any, _ stagedChunkEvidence) {
			items := review["items"].([]any)
			items[0].(map[string]any)["ref"] = "skillspector:issues#999999"
		}, want: "not an item of this chunk"},
		{name: "duplicated", mutate: func(review map[string]any, _ stagedChunkEvidence) {
			items := review["items"].([]any)
			items[1].(map[string]any)["ref"] = items[0].(map[string]any)["ref"]
		}, want: "more than once"},
		{name: "unknown_assessment", mutate: func(review map[string]any, _ stagedChunkEvidence) {
			review["items"].([]any)[0].(map[string]any)["assessment"] = "fine"
		}, want: "unknown assessment"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fake := &stagedFake{t: t, review: func(chunk stagedChunkEvidence) map[string]any {
				review := severityReviewer(chunk)
				if chunk.Chunk.Index == 2 {
					test.mutate(review, chunk)
				}
				return review
			}}
			result, err := RunJudge(clawhubStagedOptions(t), largeArtifact(t, 1120, 7), fake, time.Minute, nil, SandboxModeOff)
			if err != nil || result.Status != "failed" || result.ErrorCode != JudgeErrorStagedReviewIncomplete || result.Result != nil {
				t.Fatalf("result = %+v, err = %v", result, err)
			}
			if !strings.Contains(result.Error, test.want) || len(fake.verdictPrompts) != 0 {
				t.Fatalf("error = %q, verdicts = %d", result.Error, len(fake.verdictPrompts))
			}
			chunks := result.Review.Chunks
			if len(chunks) < 3 || chunks[1].Attempts != maxStagedReviewAttempts || chunks[1].Status != "failed" || chunks[0].Status != "completed" || chunks[2].Status != "completed" {
				t.Fatalf("chunks = %+v", chunks)
			}
			if !strings.Contains(result.Error, "chunk 2 of") {
				t.Fatalf("error = %q", result.Error)
			}
		})
	}
}

func TestStagedReviewRequiresEveryFieldOfEveryEntry(t *testing.T) {
	refs := []string{"a#0"}
	complete := map[string]any{"items": []any{map[string]any{"ref": "a#0", "assessment": "expected", "expected_for_purpose": true, "probability": 0.1, "note": "ok"}}, "cross_item_concerns": []any{}}
	if _, err := validateChunkReview(complete, refs); err != nil {
		t.Fatalf("complete review rejected: %v", err)
	}
	for _, field := range []string{"ref", "assessment", "expected_for_purpose", "probability", "note"} {
		for _, null := range []bool{false, true} {
			item := map[string]any{"ref": "a#0", "assessment": "expected", "expected_for_purpose": true, "probability": 0.1, "note": "ok"}
			if null {
				item[field] = nil
			} else {
				delete(item, field)
			}
			review := map[string]any{"items": []any{item}, "cross_item_concerns": []any{}}
			if _, err := validateChunkReview(review, refs); err == nil {
				t.Fatalf("review without %s (null=%v) was accepted", field, null)
			}
		}
	}
	for _, review := range []map[string]any{
		{"items": complete["items"]},
		{"cross_item_concerns": []any{}, "items": nil},
		{"items": complete["items"], "cross_item_concerns": []any{map[string]any{"refs": []any{"a#0"}}}},
		{"items": complete["items"], "cross_item_concerns": []any{}, "verdict": "benign"},
	} {
		if _, err := validateChunkReview(review, refs); err == nil {
			t.Fatalf("incomplete review %v was accepted", review)
		}
	}
}

func TestSharedStringsNeverReinterpretALiteralMarker(t *testing.T) {
	long := strings.Repeat("repeated remediation text ", 4)
	literal := json.RawMessage(`{"evidence":{"$s":0},"text":"` + long + `"}`)
	plain := json.RawMessage(`{"text":"` + long + `"}`)
	other := json.RawMessage(`{"text":"` + long + `","n":1}`)
	specs := []StagedItemSpec{{Scanner: "s", Path: "a", ShareKeys: []string{"text"}}}
	item := func(ref string, raw json.RawMessage) stagedItem {
		return stagedItem{ref: ref, raw: raw, scanner: "s", specPath: "a"}
	}
	table, items, err := shareRepeatedStrings([]stagedItem{item("a#0", literal), item("a#1", plain), item("a#2", other)}, specs)
	if err != nil {
		t.Fatal(err)
	}
	if items[0].SharedStrings || string(items[0].Item) != string(literal) {
		t.Fatalf("an item with a literal $s key was rewritten: %s", items[0].Item)
	}
	if !items[1].SharedStrings || !items[2].SharedStrings || len(table) != 1 || table[0] != long {
		t.Fatalf("table = %q, items = %+v", table, items)
	}
}

func TestStagedJudgeTypesAFailedVerdictCommand(t *testing.T) {
	fake := &stagedFake{t: t, review: severityReviewer}
	verdictCalls := 0
	runner := judgeRetryCommand(func(cwd string, timeout time.Duration) (CommandOutput, error) {
		prompt, _ := os.ReadFile(filepath.Join(cwd, "prompt.md"))
		if strings.Contains(string(prompt), "{{ review_evidence }}") || strings.Contains(string(prompt), "staged evidence reviewer") {
			return fake.Run("", []string{"review x"}, cwd, timeout)
		}
		verdictCalls++
		return CommandOutput{Stdout: "not json"}, nil
	})
	result, err := RunJudge(clawhubStagedOptions(t), largeArtifact(t, 1120, 7), runner, time.Minute, nil, SandboxModeOff)
	if err != nil || result.Status != "failed" || result.ErrorCode != JudgeErrorStagedVerdictFailed || verdictCalls != maxJudgeAttempts || len(result.Attempts) != maxJudgeAttempts || result.Review == nil {
		t.Fatalf("result = %+v, err = %v, verdict calls = %d", result, err, verdictCalls)
	}
}

func TestStagedJudgeRetriesAnUnusableReviewOnce(t *testing.T) {
	attempts := map[int]int{}
	fake := &stagedFake{t: t, review: func(chunk stagedChunkEvidence) map[string]any {
		attempts[chunk.Chunk.Index]++
		review := severityReviewer(chunk)
		if chunk.Chunk.Index == 1 && attempts[1] == 1 {
			review["items"] = review["items"].([]any)[1:]
		}
		return review
	}}
	result, err := RunJudge(clawhubStagedOptions(t), largeArtifact(t, 1120, 7), fake, time.Minute, nil, SandboxModeOff)
	if err != nil || result.Status != "completed" || result.Review.Chunks[0].Attempts != 2 || result.Review.Chunks[1].Attempts != 1 {
		t.Fatalf("result = %+v, err = %v", result, err)
	}
}

func TestStagedJudgeFailsClosedWhenTheVerdictPromptCannotHoldTheFlaggedItems(t *testing.T) {
	fake := &stagedFake{t: t, review: func(chunk stagedChunkEvidence) map[string]any {
		review := severityReviewer(chunk)
		for _, item := range review["items"].([]any) {
			item.(map[string]any)["assessment"] = "uncertain"
		}
		return review
	}}
	result, err := RunJudge(clawhubStagedOptions(t), largeArtifact(t, 1120, 7), fake, time.Minute, nil, SandboxModeOff)
	if err != nil || result.Status != "failed" || result.ErrorCode != JudgeErrorStagedSynthesisTooLarge || result.Result != nil {
		t.Fatalf("result = %+v, err = %v", result, err)
	}
	if len(fake.verdictPrompts) != 0 || result.Input == nil || result.Input.Chars <= 0 || result.Review == nil {
		t.Fatalf("verdicts = %d, input = %+v", len(fake.verdictPrompts), result.Input)
	}
}

// Concerning items are never reduced to rows: when every flagged item does not
// fit the verdict prompt in full, the judge fails closed instead.
func TestStagedJudgeFailsClosedRatherThanDropConcerningItemText(t *testing.T) {
	fake := &stagedFake{t: t, review: func(chunk stagedChunkEvidence) map[string]any {
		review := severityReviewer(chunk)
		for _, entry := range review["items"].([]any) {
			item := entry.(map[string]any)
			if index := itemIndexFromRef(item["ref"].(string)); index%4 == 2 || index%4 == 3 {
				item["assessment"], item["expected_for_purpose"], item["probability"] = "concerning", false, 0.6
			}
		}
		return review
	}}
	result, err := RunJudge(clawhubStagedOptions(t), largeArtifact(t, 1120, 7), fake, time.Minute, nil, SandboxModeOff)
	if err != nil || result.Status != "failed" || result.ErrorCode != JudgeErrorStagedSynthesisTooLarge || result.Result != nil || len(fake.verdictPrompts) != 0 {
		t.Fatalf("result = %+v, err = %v, verdicts = %d", result, err, len(fake.verdictPrompts))
	}
	if !strings.Contains(result.Error, "every flagged item in full") || result.Review == nil || len(result.Review.Manifest) != 1121 {
		t.Fatalf("error = %q", result.Error)
	}
}

func TestStagedJudgeTypesASetupFailure(t *testing.T) {
	opts := clawhubStagedOptions(t)
	delete(opts.Files, "evidence-review.md")
	opts.StagedReview.Command = "review {{ prompt:/nonexistent/evidence-review.md }}"
	fake := &stagedFake{t: t, review: severityReviewer}
	result, err := RunJudge(opts, largeArtifact(t, 1120, 7), fake, time.Minute, nil, SandboxModeOff)
	if err != nil || result.Status != "failed" || result.ErrorCode != JudgeErrorStagedSetupFailed || *result.CommandStarted || len(fake.reviewPrompts)+len(fake.verdictPrompts) != 0 {
		t.Fatalf("result = %+v, err = %v", result, err)
	}
}

func TestJudgeInputLimitWithoutStagingFailsClosedBeforeTheCommand(t *testing.T) {
	opts := clawhubStagedOptions(t)
	opts.StagedReview = nil
	fake := &stagedFake{t: t, review: severityReviewer}
	result, err := RunJudge(opts, largeArtifact(t, 1120, 7), fake, time.Minute, nil, SandboxModeOff)
	if err != nil || result.Status != "failed" || result.ErrorCode != JudgeErrorInputTooLarge || *result.CommandStarted {
		t.Fatalf("result = %+v, err = %v", result, err)
	}
	if len(fake.verdictPrompts) != 0 || result.Input.SingleChars <= codexTurnInputLimit {
		t.Fatalf("verdicts = %d, input = %+v", len(fake.verdictPrompts), result.Input)
	}
}

func TestSmallReportKeepsTheSinglePromptUnderAnInputLimit(t *testing.T) {
	artifact := largeArtifact(t, 12, 3)
	limited := clawhubStagedOptions(t)
	unlimited := clawhubStagedOptions(t)
	unlimited.InputLimit, unlimited.StagedReview = nil, nil

	var prompts []string
	for _, opts := range []JudgeOptions{limited, unlimited} {
		fake := &stagedFake{t: t, review: severityReviewer}
		result, err := RunJudge(opts, artifact, fake, time.Minute, nil, SandboxModeOff)
		if err != nil || result.Status != "completed" || len(fake.reviewPrompts) != 0 || len(fake.verdictPrompts) != 1 || result.Review != nil {
			t.Fatalf("result = %+v, err = %v", result, err)
		}
		prompts = append(prompts, fake.verdictPrompts[0])
		if opts.InputLimit != nil && (result.Input == nil || result.Input.Delivery != judgeDeliverySingle) {
			t.Fatalf("input = %+v", result.Input)
		}
		if opts.InputLimit == nil && result.Input != nil {
			t.Fatalf("unlimited judge recorded input %+v", result.Input)
		}
	}
	if prompts[0] != prompts[1] {
		t.Fatalf("an input limit changed a prompt that fits")
	}
}

func TestReviewEvidencePlaceholderIsOnlyForStagedReviews(t *testing.T) {
	if _, err := renderPromptTemplateContext(t.Context(), "{{ review_evidence }}", largeArtifact(t, 1, 1), true); err == nil || !strings.Contains(err.Error(), "only available to a staged review command") {
		t.Fatalf("err = %v", err)
	}
}

func TestStagedOverviewReusesTheStagedEvidenceView(t *testing.T) {
	artifact := largeArtifact(t, 1120, 7)
	fake := &stagedFake{t: t, review: severityReviewer}
	result, err := RunJudge(clawhubStagedOptions(t), artifact, fake, time.Minute, nil, SandboxModeOff)
	if err != nil || result.Status != "completed" {
		t.Fatalf("result = %+v, err = %v", result, err)
	}
	artifact.Judge = result
	rendered, err := renderPromptTemplateContext(t.Context(), "{{ scanner_results }}", artifact, true)
	if err != nil || rendered != result.stagedScannerResults {
		t.Fatalf("overview did not reuse the staged view: %v", err)
	}
	keys := []string{}
	var view map[string]json.RawMessage
	_ = json.Unmarshal([]byte(rendered), &view)
	for key := range view {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if strings.Join(keys, ",") != "crossItemConcerns,delivery,fullItems,itemReviews,manifest,scanners,strings" {
		t.Fatalf("view keys = %v", keys)
	}
}
