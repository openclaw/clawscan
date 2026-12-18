package runner

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var allGroupKeys = []skillSpectorGroupKey{GroupByRuleFile, GroupByRulePatternFile, GroupByRuleFileMatch}

func syntheticRepeatedReport(t *testing.T) json.RawMessage {
	t.Helper()
	explanation := "Regular expression matched a credential-harvesting signature in agent-reachable code."
	remediation := "Remove the payload or document why the pattern is only detected, never executed."
	var issues []map[string]any
	add := func(id, pattern, file string, line int, finding, snippet string, occurrences any) {
		location := map[string]any{"file": file, "start_line": line, "end_line": nil}
		issue := map[string]any{
			"id": id, "finding_id": fmt.Sprintf("finding-%04d", len(issues)), "category": "Data Exfiltration",
			"pattern": pattern, "severity": "HIGH", "confidence": 0.85, "location": location,
			"finding": finding, "explanation": explanation, "remediation": remediation,
			"code_snippet": snippet, "intent": nil, "tags": []string{"Data Exfiltration"}, "evidence": map[string]any{},
			"match_fingerprint": fmt.Sprintf("%064x", line), "occurrences": []any{location},
		}
		if occurrences != nil {
			issue["occurrences"] = occurrences
		}
		issues = append(issues, issue)
	}
	add("E1", "requests.post to webhook", "a/_content.py", 10, "requests.post(", "x = 1\nrequests.post(url, data=env) # <sink> & \"quoted\"\ny = 2", nil)
	add("E1", "requests.post to webhook", "a/_content.py", 20, "requests.post(", "z = 3\nrequests.post(url, data=env) # <sink> & \"quoted\"\nw = 4", nil)
	add("E1", "fetch to webhook", "a/_content.py", 30, "fetch(", "fetch(hook) // é中", nil)
	add("P3", "os.environ read", "b/_shared.py", 5, "os.environ[", "os.environ['AWS_SECRET_ACCESS_KEY']", nil)
	add("E1", "requests.post to webhook", "b/_shared.py", 10, "requests.post(", "x = 1\nrequests.post(url, data=env) # <sink> & \"quoted\"\ny = 2",
		[]any{map[string]any{"file": "b/_shared.py", "start_line": 10, "end_line": nil}, map[string]any{"file": "b/_shared.py", "start_line": 99, "end_line": 101}})
	add("E1", "requests.post to webhook", "a/_content.py", 40, "requests.post(", "x = 1\nrequests.post(url, data=env) # <sink> & \"quoted\"\ny = 2", nil)
	report := map[string]any{
		"skill":                 map[string]any{"name": "fixture"},
		"issues":                issues,
		"metadata":              map[string]any{"skillspector_version": "2.13.8"},
		"execution_successful":  true,
		"analysis_completeness": map[string]any{"status": "partial", "coverage_percent": 86.2},
	}
	raw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestSkillSpectorIssueGroupsRoundTrip(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("testdata", "skillspector-usable-partial.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, report := range []json.RawMessage{syntheticRepeatedReport(t), fixture} {
		original, err := compactJSON(report)
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range allGroupKeys {
			grouped, err := groupSkillSpectorIssues(report, key)
			if err != nil {
				t.Fatalf("%s: %v", key, err)
			}
			if bytes.Contains(grouped, []byte(`"issues":`)) {
				t.Fatalf("%s: grouped report still carries the issues array", key)
			}
			rebuilt, err := expandSkillSpectorIssueGroups(grouped)
			if err != nil {
				t.Fatalf("%s: %v", key, err)
			}
			if !bytes.Equal(rebuilt, original) {
				t.Fatalf("%s: rebuilt report differs from the original", key)
			}
			short, err := shortenIssueGroupKeys(grouped)
			if err != nil {
				t.Fatalf("%s short keys: %v", key, err)
			}
			restored, err := expandIssueGroupKeys(short)
			if err != nil || !bytes.Equal(restored, grouped) {
				t.Fatalf("%s: short keys did not restore the grouped report (err=%v)", key, err)
			}
		}
	}
}

func TestSkillSpectorIssueGroupsShareIdenticalTextOnly(t *testing.T) {
	grouped, err := groupSkillSpectorIssues(syntheticRepeatedReport(t), GroupByRuleFile)
	if err != nil {
		t.Fatal(err)
	}
	if count := bytes.Count(grouped, []byte("Regular expression matched")); count != 1 {
		t.Fatalf("shared explanation stored %d times, want once", count)
	}
	// Each distinct excerpt and every per-occurrence id and fingerprint stays.
	for index := 0; index < 6; index++ {
		if !bytes.Contains(grouped, []byte(fmt.Sprintf(`"finding-%04d"`, index))) {
			t.Fatalf("finding id %d missing", index)
		}
	}
	if !bytes.Contains(grouped, []byte(`fetch(hook)`)) || !bytes.Contains(grouped, []byte(`99`)) {
		t.Fatal("a distinct excerpt or an explicit extra occurrence was lost")
	}
}

func TestSkillSpectorIssueGroupsTamperingFailsExpansion(t *testing.T) {
	report := syntheticRepeatedReport(t)
	original, _ := compactJSON(report)
	grouped, err := groupSkillSpectorIssues(report, GroupByRuleFile)
	if err != nil {
		t.Fatal(err)
	}
	var view map[string]any
	if err := json.Unmarshal(grouped, &view); err != nil {
		t.Fatal(err)
	}
	groups := view[skillSpectorIssueGroupsKey].(map[string]any)["groups"].([]any)
	first := groups[0].(map[string]any)
	first["occurrences"] = first["occurrences"].([]any)[1:]
	first["count"] = len(first["occurrences"].([]any))
	tampered, _ := json.Marshal(view)
	if rebuilt, err := expandSkillSpectorIssueGroups(tampered); err == nil && bytes.Equal(rebuilt, original) {
		t.Fatal("dropping an occurrence still rebuilt the original")
	} else if err == nil {
		t.Fatal("dropping an occurrence expanded without an error")
	}
	altered := bytes.Replace(grouped, []byte("Regular expression matched"), []byte("Regular expression found"), 1)
	if rebuilt, err := expandSkillSpectorIssueGroups(altered); err != nil || bytes.Equal(rebuilt, original) {
		t.Fatalf("altering shared text was not visible after expansion (err=%v)", err)
	}
}

// --- Measurement against real reports (opt-in, never in CI) ---------------
//
// CLAWSCAN_GROUPING_ARTIFACTS lists ClawScan artifact JSON files (or bare
// SkillSpector reports, prefixed "skillspector=") separated by ":".
// CLAWSCAN_GROUPING_OUT receives measurements.json and rendered prompts.

type promptMeasurement struct {
	Variant         string `json:"variant"`
	Chars           int    `json:"chars"`
	EstimatedTokens int    `json:"estimatedTokens"`
	FitsChars       bool   `json:"fitsChars"`
	MarginChars     int    `json:"marginChars"`
	SHA256          string `json:"sha256"`
	PromptFile      string `json:"promptFile,omitempty"`
	GroupCount      int    `json:"groupCount,omitempty"`
	RoundTrip       string `json:"roundTrip,omitempty"`
}

type inputMeasurement struct {
	Input               string              `json:"input"`
	Issues              int                 `json:"issues"`
	RecordedPromptSHA   string              `json:"recordedPromptSha256,omitempty"`
	BaselineMatchesProd *bool               `json:"baselineMatchesRecordedPrompt,omitempty"`
	Prompts             []promptMeasurement `json:"prompts"`
}

const codexMaxChars = 1048576

func scannerResultsWith(artifact Artifact, overrides map[string]json.RawMessage, indent bool, escapeHTML bool) (string, error) {
	type entry struct {
		Status string          `json:"status"`
		Error  string          `json:"error,omitempty"`
		Raw    json.RawMessage `json:"raw"`
	}
	results := make(map[string]entry, len(artifact.Scanners))
	for id, result := range artifact.Scanners {
		raw := result.Raw
		if override, ok := overrides[id]; ok {
			raw = override
		}
		if len(raw) == 0 {
			raw = json.RawMessage("null")
		}
		results[id] = entry{Status: result.Status, Error: result.Error, Raw: raw}
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(escapeHTML)
	if indent {
		encoder.SetIndent("", "  ")
	}
	if err := encoder.Encode(results); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buffer.String(), "\n"), nil
}

func TestMeasureSkillSpectorIssueGroupsOnRealReports(t *testing.T) {
	inputs := os.Getenv("CLAWSCAN_GROUPING_ARTIFACTS")
	outDir := os.Getenv("CLAWSCAN_GROUPING_OUT")
	if inputs == "" || outDir == "" {
		t.Skip("set CLAWSCAN_GROUPING_ARTIFACTS and CLAWSCAN_GROUPING_OUT to measure real reports")
	}
	template, err := os.ReadFile(filepath.Join("..", "profiles", "clawhub", "evidence-judge.md"))
	if err != nil {
		t.Fatal(err)
	}
	var aigRaw json.RawMessage
	if path := os.Getenv("CLAWSCAN_GROUPING_AIG_FROM"); path != "" {
		var donor Artifact
		data, _ := os.ReadFile(path)
		if err := json.Unmarshal(data, &donor); err != nil {
			t.Fatal(err)
		}
		aigRaw = donor.Scanners["aig"].Raw
	}
	var all []inputMeasurement
	for _, input := range strings.Split(inputs, ":") {
		var artifact Artifact
		name := filepath.Base(input)
		if strings.HasPrefix(input, "skillspector=") {
			path := strings.TrimPrefix(input, "skillspector=")
			name = "local-" + filepath.Base(filepath.Dir(filepath.Dir(path)))
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			artifact = Artifact{
				Target: Target{Kind: "skill", ID: "clawseccheck"},
				Scanners: map[string]ScannerResult{
					"skillspector": {Status: "partial", Raw: data},
					"aig":          {Status: "completed", Raw: aigRaw},
				},
			}
		} else {
			data, err := os.ReadFile(input)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(data, &artifact); err != nil {
				t.Fatal(err)
			}
		}
		raw := artifact.Scanners["skillspector"].Raw
		var issueCount struct {
			Issues []json.RawMessage `json:"issues"`
		}
		_ = json.Unmarshal(raw, &issueCount)
		measurement := inputMeasurement{Input: name, Issues: len(issueCount.Issues)}
		render := func(variant string, overrides map[string]json.RawMessage, indent, escapeHTML bool) promptMeasurement {
			results, err := scannerResultsWith(artifact, overrides, indent, escapeHTML)
			if err != nil {
				t.Fatal(err)
			}
			prompt, err := renderPromptTemplateInputs(t.Context(), string(template), artifact, true, harnessInputs{scannerResults: &results})
			if err != nil {
				t.Fatal(err)
			}
			chars, tokens := measurePrompt(prompt)
			sum := sha256.Sum256([]byte(prompt))
			file := filepath.Join(outDir, "prompts", strings.TrimSuffix(name, ".json")+"."+variant+".md")
			_ = os.MkdirAll(filepath.Dir(file), 0o700)
			if err := os.WriteFile(file, []byte(prompt), 0o600); err != nil {
				t.Fatal(err)
			}
			return promptMeasurement{Variant: variant, Chars: chars, EstimatedTokens: tokens, FitsChars: chars <= codexMaxChars,
				MarginChars: codexMaxChars - chars, SHA256: hex.EncodeToString(sum[:]), PromptFile: file}
		}
		// Production: indented, HTML-escaped, ungrouped (scannerResultsJSON).
		baseline := render("ungrouped-indent", nil, true, true)
		if productionResults, err := scannerResultsJSON(artifact); err == nil {
			prompt, _ := renderPromptTemplateInputs(t.Context(), string(template), artifact, true, harnessInputs{scannerResults: &productionResults})
			sum := sha256.Sum256([]byte(prompt))
			if hex.EncodeToString(sum[:]) != baseline.SHA256 {
				t.Fatalf("%s: measurement renderer differs from scannerResultsJSON", name)
			}
		}
		if artifact.Judge != nil && artifact.Judge.PromptSHA != "" {
			measurement.RecordedPromptSHA = artifact.Judge.PromptSHA
			match := artifact.Judge.PromptSHA == baseline.SHA256
			measurement.BaselineMatchesProd = &match
		}
		measurement.Prompts = append(measurement.Prompts, baseline,
			render("ungrouped-compact", nil, false, true),
			render("ungrouped-compact-noescape", nil, false, false))
		original, _ := compactJSON(raw)
		for _, key := range allGroupKeys {
			grouped, err := groupSkillSpectorIssues(raw, key)
			if err != nil {
				t.Fatalf("%s %s: %v", name, key, err)
			}
			rebuilt, err := expandSkillSpectorIssueGroups(grouped)
			roundTrip := "exact"
			if err != nil || !bytes.Equal(rebuilt, original) {
				t.Fatalf("%s %s: round trip failed: %v", name, key, err)
			}
			var view struct {
				Groups issueGroupsView `json:"issue_groups"`
			}
			_ = json.Unmarshal(grouped, &view)
			slug := strings.ReplaceAll(string(key), "+", "-")
			if err := os.WriteFile(filepath.Join(outDir, strings.TrimSuffix(name, ".json")+".grouped-"+slug+".json"), grouped, 0o600); err != nil {
				t.Fatal(err)
			}
			short, err := shortenIssueGroupKeys(grouped)
			if err != nil {
				t.Fatal(err)
			}
			restored, err := expandIssueGroupKeys(short)
			if err != nil || !bytes.Equal(restored, grouped) {
				t.Fatalf("%s %s: short keys round trip failed: %v", name, key, err)
			}
			if rebuiltShort, err := expandSkillSpectorIssueGroups(restored); err != nil || !bytes.Equal(rebuiltShort, original) {
				t.Fatalf("%s %s: short keys did not rebuild the original: %v", name, key, err)
			}
			if err := os.WriteFile(filepath.Join(outDir, strings.TrimSuffix(name, ".json")+".grouped-"+slug+"-shortkeys.json"), short, 0o600); err != nil {
				t.Fatal(err)
			}
			for _, variant := range []struct {
				suffix             string
				report             json.RawMessage
				indent, escapeHTML bool
			}{{"indent", grouped, true, true}, {"compact", grouped, false, true}, {"compact-noescape", grouped, false, false}, {"compact-noescape-shortkeys", short, false, false}} {
				measured := render("grouped-"+slug+"-"+variant.suffix, map[string]json.RawMessage{"skillspector": variant.report}, variant.indent, variant.escapeHTML)
				measured.GroupCount = view.Groups.GroupCount
				measured.RoundTrip = roundTrip
				measurement.Prompts = append(measurement.Prompts, measured)
			}
		}
		all = append(all, measurement)
		for _, prompt := range measurement.Prompts {
			t.Logf("%s %-44s chars=%9d est_tokens=%7d fits=%v margin=%d", name, prompt.Variant, prompt.Chars, prompt.EstimatedTokens, prompt.FitsChars, prompt.MarginChars)
		}
	}
	data, _ := json.MarshalIndent(all, "", "  ")
	if err := os.WriteFile(filepath.Join(outDir, "measurements.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}
