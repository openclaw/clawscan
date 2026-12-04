package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Staged evidence review.
//
// A judge command has a hard input limit (for the Codex app-server, a
// turn/start user message above 1<<20 characters is refused) and the model
// behind it has a context window. Large scanner reports can exceed both. The
// staged path never trims evidence to fit. It delivers every scanner finding
// item, unchanged, to exactly one bounded review chunk, verifies that each
// chunk's review accounts for every item it was given, and then asks the
// verdict command to decide from:
//
//   - every scanner's status, error and raw report with only the declared item
//     arrays moved out (coverage gaps, limitations, components and metadata
//     stay in full);
//   - one manifest row per item with its declared identity and location fields
//     and the chunk review's assessment;
//   - the complete raw item for every item a review marked as anything other
//     than clearly expected, low-risk behavior; and
//   - every cross-item concern a review raised.
//
// Any part that cannot be represented within the declared limit fails the
// judge closed with a typed error code; nothing is summarized away.

const (
	judgeDeliverySingle = "single"
	judgeDeliveryStaged = "staged"

	// JudgeErrorInputTooLarge: the single verdict prompt exceeds the declared
	// input limit and no staged review is configured.
	JudgeErrorInputTooLarge = "input_too_large"
	// JudgeErrorStagedEvidenceTooLarge: the shared scanner context, or one
	// item with it, cannot fit in a single review chunk.
	JudgeErrorStagedEvidenceTooLarge = "staged_evidence_too_large"
	// JudgeErrorStagedReviewIncomplete: a review chunk failed or did not
	// account for exactly the items it was given.
	JudgeErrorStagedReviewIncomplete = "staged_review_incomplete"
	// JudgeErrorStagedSynthesisTooLarge: the verdict prompt over the staged
	// evidence view exceeds the declared input limit.
	JudgeErrorStagedSynthesisTooLarge = "staged_synthesis_too_large"
	// JudgeErrorStagedSetupFailed: staging could not be prepared, for
	// example because the review prompt could not be read or rendered.
	JudgeErrorStagedSetupFailed = "staged_setup_failed"
	// JudgeErrorStagedVerdictFailed: every item was reviewed, but the
	// verdict command failed or produced no usable JSON object.
	JudgeErrorStagedVerdictFailed = "staged_verdict_failed"

	// maxConcurrentStagedReviews bounds review commands running at once.
	maxConcurrentStagedReviews = 4

	// estimatedBytesPerToken is deliberately conservative. Measured on large
	// SkillSpector reports with the o200k tokenizer, compact JSON averages
	// about 3.8 UTF-8 bytes per token; Codex's own estimates use 4.
	estimatedBytesPerToken = 3

	// maxStagedReviewAttempts mirrors maxJudgeAttempts: a review that exits
	// successfully with unusable output is retried once.
	maxStagedReviewAttempts = 2

	// stagedChunkSlackBytes reserves room for the chunk header, whose size
	// depends on the final chunk count. Every rendered prompt is still checked
	// exactly before it is sent.
	stagedChunkSlackBytes = 4096
)

// JudgeInputLimit is the largest prompt a judge command accepts, in Unicode
// characters and in conservatively estimated model tokens. Zero disables a
// dimension.
type JudgeInputLimit struct {
	MaxChars           int `json:"maxChars"`
	MaxEstimatedTokens int `json:"maxEstimatedTokens"`
}

func (limit JudgeInputLimit) fits(chars int, tokens int) bool {
	if limit.MaxChars > 0 && chars > limit.MaxChars {
		return false
	}
	if limit.MaxEstimatedTokens > 0 && tokens > limit.MaxEstimatedTokens {
		return false
	}
	return true
}

func measurePrompt(prompt string) (chars int, tokens int) {
	return utf8.RuneCountInString(prompt), estimateTokens(len(prompt))
}

func estimateTokens(bytes int) int {
	return (bytes + estimatedBytesPerToken - 1) / estimatedBytesPerToken
}

type judgeInputTooLargeError struct {
	chars  int
	tokens int
	limit  JudgeInputLimit
}

func (err *judgeInputTooLargeError) Error() string {
	return fmt.Sprintf("judge prompt is %d characters (~%d estimated tokens), over the declared input limit of %d characters / %d estimated tokens", err.chars, err.tokens, err.limit.MaxChars, err.limit.MaxEstimatedTokens)
}

// JudgeInputRecord is recorded on judge results that declare an input limit.
type JudgeInputRecord struct {
	Delivery           string `json:"delivery"`
	Chars              int    `json:"chars"`
	EstimatedTokens    int    `json:"estimatedTokens"`
	MaxChars           int    `json:"maxChars"`
	MaxEstimatedTokens int    `json:"maxEstimatedTokens"`
	// SingleChars and SingleEstimatedTokens size the single prompt that was
	// not sent because it exceeded the limit.
	SingleChars           int `json:"singleChars,omitempty"`
	SingleEstimatedTokens int `json:"singleEstimatedTokens,omitempty"`
}

// StagedReviewOptions configures staged evidence delivery.
type StagedReviewOptions struct {
	// Command reviews one chunk. It must be as confined as the verdict
	// command and render {{ review_evidence }} in its prompt.
	Command string
	// Items declares which arrays inside which scanner reports hold
	// individually reviewable finding items.
	Items []StagedItemSpec
}

// StagedItemSpec declares one array of finding items in a scanner report.
type StagedItemSpec struct {
	Scanner string
	// Path is a dotted path from the report root to an array; "*" walks every
	// element of an intermediate array (for example "runs.*.results").
	Path string
	// GroupBy is a dotted path inside an item whose string value keeps
	// related items (usually the same file) in the same chunk.
	GroupBy string
	// Manifest lists dotted paths inside an item copied verbatim into the
	// verdict prompt's manifest row for every item.
	Manifest []string
}

// StagedReviewRecord is the auditable record of a staged delivery.
type StagedReviewRecord struct {
	ManifestSHA256 string               `json:"manifestSha256"`
	Items          int                  `json:"items"`
	Manifest       []StagedManifestItem `json:"manifest"`
	Chunks         []StagedReviewChunk  `json:"chunks"`
}

// StagedManifestItem identifies one delivered item by stable ref and the
// SHA-256 of its compact JSON.
type StagedManifestItem struct {
	Ref    string `json:"ref"`
	SHA256 string `json:"sha256"`
	Chunk  int    `json:"chunk"`
}

// StagedReviewChunk records one review command.
type StagedReviewChunk struct {
	Index           int         `json:"index"`
	Items           int         `json:"items"`
	ItemsSHA256     string      `json:"itemsSha256"`
	Chars           int         `json:"chars"`
	EstimatedTokens int         `json:"estimatedTokens"`
	CommandStarted  *bool       `json:"commandStarted,omitempty"`
	PromptSHA       string      `json:"promptSha256,omitempty"`
	OutputSchemaSHA string      `json:"outputSchemaSha256,omitempty"`
	Status          string      `json:"status"`
	Error           string      `json:"error"`
	Attempts        int         `json:"attempts"`
	DurationMs      int64       `json:"durationMs"`
	Result          interface{} `json:"result"`
}

var reviewHarness = harnessKind{label: "Staged review", prefix: "review"}

type stagedItem struct {
	ref      string
	group    string
	raw      json.RawMessage
	sha256   string
	scanner  string
	specPath string
}

type stagedScannerEntry struct {
	Status string          `json:"status"`
	Error  string          `json:"error,omitempty"`
	Raw    json.RawMessage `json:"raw"`
}

type stagedEvidence struct {
	// context holds every scanner entry with declared item arrays replaced
	// by a marker; it is repeated in every chunk and in the verdict view.
	context map[string]stagedScannerEntry
	items   []stagedItem
}

// marshalStaged encodes without HTML escaping so that scanner text such as
// "<script>" is not inflated to "<script>". Both are the same JSON.
func marshalStaged(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n")), nil
}

func compactRaw(raw json.RawMessage) (json.RawMessage, error) {
	return marshalStaged(raw)
}

// buildStagedEvidence splits declared item arrays out of the scanner reports.
// Reports and items are re-encoded compactly; the content is unchanged.
func buildStagedEvidence(artifact Artifact, specs []StagedItemSpec) (*stagedEvidence, error) {
	evidence := &stagedEvidence{context: map[string]stagedScannerEntry{}}
	bySpecScanner := map[string][]StagedItemSpec{}
	for _, spec := range specs {
		bySpecScanner[spec.Scanner] = append(bySpecScanner[spec.Scanner], spec)
	}
	for _, id := range sortedKeys(artifact.Scanners) {
		result := artifact.Scanners[id]
		raw := result.Raw
		if len(raw) == 0 {
			raw = json.RawMessage("null")
		}
		for _, spec := range bySpecScanner[id] {
			var err error
			raw, err = extractStagedItems(raw, id, spec, evidence)
			if err != nil {
				return nil, fmt.Errorf("stage %s items at %s: %w", id, spec.Path, err)
			}
		}
		compacted, err := compactRaw(raw)
		if err != nil {
			return nil, fmt.Errorf("stage scanner %s report: %w", id, err)
		}
		evidence.context[id] = stagedScannerEntry{Status: result.Status, Error: result.Error, Raw: compacted}
	}
	return evidence, nil
}

func extractStagedItems(raw json.RawMessage, scanner string, spec StagedItemSpec, evidence *stagedEvidence) (json.RawMessage, error) {
	segments := strings.Split(spec.Path, ".")
	return replaceStagedArray(raw, segments, nil, scanner, spec, evidence)
}

func replaceStagedArray(raw json.RawMessage, segments []string, walked []string, scanner string, spec StagedItemSpec, evidence *stagedEvidence) (json.RawMessage, error) {
	if len(segments) == 0 {
		var array []json.RawMessage
		if err := json.Unmarshal(raw, &array); err != nil {
			// Not an array of items: leave it in place so nothing is lost.
			return raw, nil
		}
		instance := strings.Join(walked, ".")
		for index, element := range array {
			compacted, err := compactRaw(element)
			if err != nil {
				return nil, err
			}
			item := stagedItem{
				ref:      fmt.Sprintf("%s:%s#%d", scanner, instance, index),
				raw:      compacted,
				sha256:   sha256Hex(string(compacted)),
				scanner:  scanner,
				specPath: spec.Path,
			}
			if spec.GroupBy != "" {
				if value, ok := lookupJSONPath(compacted, strings.Split(spec.GroupBy, ".")); ok {
					var group string
					if json.Unmarshal(value, &group) == nil {
						item.group = group
					}
				}
			}
			evidence.items = append(evidence.items, item)
		}
		marker := map[string]any{
			"$stagedItems": scanner + ":" + instance,
			"count":        len(array),
			"delivery":     "Each element was delivered unchanged as an item with ref " + scanner + ":" + instance + "#<index>.",
		}
		return marshalStaged(marker)
	}
	segment := segments[0]
	if segment == "*" {
		var array []json.RawMessage
		if err := json.Unmarshal(raw, &array); err != nil {
			return raw, nil
		}
		for index := range array {
			replaced, err := replaceStagedArray(array[index], segments[1:], append(append([]string(nil), walked...), strconv.Itoa(index)), scanner, spec, evidence)
			if err != nil {
				return nil, err
			}
			array[index] = replaced
		}
		return marshalStaged(array)
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil || object == nil {
		return raw, nil
	}
	child, ok := object[segment]
	if !ok {
		return raw, nil
	}
	replaced, err := replaceStagedArray(child, segments[1:], append(append([]string(nil), walked...), segment), scanner, spec, evidence)
	if err != nil {
		return nil, err
	}
	object[segment] = replaced
	return marshalStaged(object)
}

func lookupJSONPath(raw json.RawMessage, segments []string) (json.RawMessage, bool) {
	current := raw
	for _, segment := range segments {
		if index, err := strconv.Atoi(segment); err == nil {
			var array []json.RawMessage
			if json.Unmarshal(current, &array) != nil || index < 0 || index >= len(array) {
				return nil, false
			}
			current = array[index]
			continue
		}
		var object map[string]json.RawMessage
		if json.Unmarshal(current, &object) != nil || object == nil {
			return nil, false
		}
		next, ok := object[segment]
		if !ok {
			return nil, false
		}
		current = next
	}
	return current, true
}

type stagedChunk struct {
	items       []int
	splitGroups []string
}

type stagedChunkItem struct {
	Ref  string          `json:"ref"`
	Item json.RawMessage `json:"item"`
	// SharedStrings marks a full item whose long repeated strings were
	// replaced by {"$s": index} references into the view's strings table.
	// Items without it are verbatim, even if they contain a "$s" key.
	SharedStrings bool `json:"sharedStrings,omitempty"`
}

type stagedChunkHeader struct {
	Index       int      `json:"index"`
	Of          int      `json:"of"`
	Items       int      `json:"items"`
	SplitGroups []string `json:"splitGroups"`
}

type stagedChunkEvidence struct {
	Chunk    stagedChunkHeader             `json:"chunk"`
	Scanners map[string]stagedScannerEntry `json:"scanners"`
	Items    []stagedChunkItem             `json:"items"`
}

func (evidence *stagedEvidence) renderChunk(chunk stagedChunk, index int, of int) (string, error) {
	items := make([]stagedChunkItem, 0, len(chunk.items))
	for _, itemIndex := range chunk.items {
		item := evidence.items[itemIndex]
		items = append(items, stagedChunkItem{Ref: item.ref, Item: item.raw})
	}
	splitGroups := chunk.splitGroups
	if splitGroups == nil {
		splitGroups = []string{}
	}
	payload := stagedChunkEvidence{
		Chunk:    stagedChunkHeader{Index: index, Of: of, Items: len(chunk.items), SplitGroups: splitGroups},
		Scanners: evidence.context,
		Items:    items,
	}
	encoded, err := marshalStaged(payload)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

type promptSize struct {
	chars int
	bytes int
}

func sizeOf(value string) promptSize {
	return promptSize{chars: utf8.RuneCountInString(value), bytes: len(value)}
}

func (size promptSize) plus(other promptSize) promptSize {
	return promptSize{chars: size.chars + other.chars, bytes: size.bytes + other.bytes}
}

func (size promptSize) fits(limit JudgeInputLimit) bool {
	return limit.fits(size.chars, estimateTokens(size.bytes))
}

// planStagedChunks packs items into chunks in report order, keeping each group
// together unless it alone exceeds a chunk. base is the size of a review prompt
// with no items.
func (evidence *stagedEvidence) planStagedChunks(base promptSize, limit JudgeInputLimit) ([]stagedChunk, error) {
	slack := promptSize{chars: stagedChunkSlackBytes, bytes: stagedChunkSlackBytes}
	empty := base.plus(slack)
	if !empty.fits(limit) {
		return nil, fmt.Errorf("the shared scanner context alone (%d characters) does not fit one review prompt", base.chars)
	}
	var order []string
	groups := map[string][]int{}
	for index, item := range evidence.items {
		key := item.group
		if _, seen := groups[key]; !seen {
			order = append(order, key)
		}
		groups[key] = append(groups[key], index)
	}
	itemSize := func(index int) promptSize {
		item := evidence.items[index]
		encoded, _ := marshalStaged(stagedChunkItem{Ref: item.ref, Item: item.raw})
		// One separating comma per item.
		return sizeOf(string(encoded)).plus(promptSize{chars: 1, bytes: 1})
	}
	var chunks []stagedChunk
	current := stagedChunk{}
	currentSize := empty
	flush := func() {
		if len(current.items) > 0 {
			chunks = append(chunks, current)
		}
		current = stagedChunk{}
		currentSize = empty
	}
	for _, key := range order {
		members := groups[key]
		groupSize := promptSize{}
		sizes := make([]promptSize, len(members))
		for position, index := range members {
			sizes[position] = itemSize(index)
			groupSize = groupSize.plus(sizes[position])
		}
		if currentSize.plus(groupSize).fits(limit) {
			current.items = append(current.items, members...)
			currentSize = currentSize.plus(groupSize)
			continue
		}
		if empty.plus(groupSize).fits(limit) {
			flush()
			current.items = append(current.items, members...)
			currentSize = currentSize.plus(groupSize)
			continue
		}
		// The group alone exceeds a chunk: split it across consecutive
		// chunks, each named as a split group so reviewers know it continues.
		flush()
		for position, index := range members {
			if !empty.plus(sizes[position]).fits(limit) {
				return nil, fmt.Errorf("item %s (%d characters) does not fit one review prompt with the shared scanner context", evidence.items[index].ref, sizes[position].chars)
			}
			if !currentSize.plus(sizes[position]).fits(limit) {
				flush()
			}
			if len(current.splitGroups) == 0 {
				current.splitGroups = []string{key}
			}
			current.items = append(current.items, index)
			currentSize = currentSize.plus(sizes[position])
		}
		flush()
	}
	flush()
	return chunks, nil
}

var stagedAssessments = map[string]bool{"expected": true, "concerning": true, "malicious_indicator": true, "uncertain": true}

type stagedItemReview struct {
	Ref                string  `json:"ref"`
	Assessment         string  `json:"assessment"`
	ExpectedForPurpose bool    `json:"expected_for_purpose"`
	Probability        float64 `json:"probability"`
	Note               string  `json:"note"`
}

type stagedConcern struct {
	Refs    []string `json:"refs"`
	Concern string   `json:"concern"`
}

type stagedChunkReview struct {
	Items             []stagedItemReview `json:"items"`
	CrossItemConcerns []stagedConcern    `json:"cross_item_concerns"`
}

// validateChunkReview checks that a review accounts for exactly the items in
// its chunk, once each, with a recognized assessment.
// strictChunkReview mirrors the review schema with pointers so that a
// missing or null required field is detected rather than read as a zero value.
type strictChunkReview struct {
	Items *[]struct {
		Ref                *string  `json:"ref"`
		Assessment         *string  `json:"assessment"`
		ExpectedForPurpose *bool    `json:"expected_for_purpose"`
		Probability        *float64 `json:"probability"`
		Note               *string  `json:"note"`
	} `json:"items"`
	CrossItemConcerns *[]struct {
		Refs    *[]string `json:"refs"`
		Concern *string   `json:"concern"`
	} `json:"cross_item_concerns"`
}

func decodeChunkReview(result any) (stagedChunkReview, error) {
	var review stagedChunkReview
	encoded, err := json.Marshal(result)
	if err != nil {
		return review, err
	}
	var strict strictChunkReview
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&strict); err != nil {
		return review, fmt.Errorf("review output does not match the staged review schema: %w", err)
	}
	if strict.Items == nil || strict.CrossItemConcerns == nil {
		return review, errors.New("review output lacks items or cross_item_concerns")
	}
	for position, item := range *strict.Items {
		if item.Ref == nil || item.Assessment == nil || item.ExpectedForPurpose == nil || item.Probability == nil || item.Note == nil {
			return review, fmt.Errorf("review item %d lacks a required field", position)
		}
		review.Items = append(review.Items, stagedItemReview{Ref: *item.Ref, Assessment: *item.Assessment, ExpectedForPurpose: *item.ExpectedForPurpose, Probability: *item.Probability, Note: *item.Note})
	}
	for position, concern := range *strict.CrossItemConcerns {
		if concern.Refs == nil || concern.Concern == nil {
			return review, fmt.Errorf("cross-item concern %d lacks a required field", position)
		}
		review.CrossItemConcerns = append(review.CrossItemConcerns, stagedConcern{Refs: *concern.Refs, Concern: *concern.Concern})
	}
	return review, nil
}

func validateChunkReview(result any, refs []string) (stagedChunkReview, error) {
	review, err := decodeChunkReview(result)
	if err != nil {
		return review, err
	}
	expected := make(map[string]bool, len(refs))
	for _, ref := range refs {
		expected[ref] = true
	}
	seen := make(map[string]bool, len(refs))
	for _, item := range review.Items {
		if !expected[item.Ref] {
			return review, fmt.Errorf("review names %q, which is not an item of this chunk", item.Ref)
		}
		if seen[item.Ref] {
			return review, fmt.Errorf("review names %q more than once", item.Ref)
		}
		seen[item.Ref] = true
		if !stagedAssessments[item.Assessment] {
			return review, fmt.Errorf("review gives %q an unknown assessment %q", item.Ref, item.Assessment)
		}
		if math.IsNaN(item.Probability) || item.Probability < 0 || item.Probability > 1 {
			return review, fmt.Errorf("review gives %q a probability outside 0..1", item.Ref)
		}
	}
	var missing []string
	for _, ref := range refs {
		if !seen[ref] {
			missing = append(missing, ref)
		}
	}
	if len(missing) > 0 {
		sample := missing
		if len(sample) > 5 {
			sample = sample[:5]
		}
		return review, fmt.Errorf("review omits %d of %d items (first: %s)", len(missing), len(refs), strings.Join(sample, ", "))
	}
	for _, concern := range review.CrossItemConcerns {
		if len(concern.Refs) == 0 {
			return review, errors.New("a cross-item concern names no items")
		}
		for _, ref := range concern.Refs {
			if !expected[ref] {
				return review, fmt.Errorf("a cross-item concern names %q, which is not an item of this chunk", ref)
			}
		}
	}
	return review, nil
}

// needsFullItem reports whether the verdict prompt should repeat an item in
// full: every item a review did not clear as expected, low-probability
// behavior.
func needsFullItem(review stagedItemReview) bool {
	return review.Assessment != "expected" || !review.ExpectedForPurpose || review.Probability >= 0.5
}

// requiresFullItem reports whether an item must be repeated in full for a
// verdict to be possible at all: items a review found malicious or could not
// clear. These decide between suspicious and malicious.
func requiresFullItem(review stagedItemReview) bool {
	return review.Assessment == "malicious_indicator" || review.Assessment == "uncertain"
}

const (
	fullItemsAll      = "every item not cleared as expected"
	fullItemsRequired = "only malicious_indicator and uncertain items"
)

type stagedConcernView struct {
	Chunk   int      `json:"chunk"`
	Refs    []string `json:"refs"`
	Concern string   `json:"concern"`
}

type stagedManifestView struct {
	SHA256 string `json:"sha256"`
	Items  int    `json:"items"`
	Chunks int    `json:"chunks"`
}

type stagedReviewGroup struct {
	Group string              `json:"group"`
	Rows  [][]json.RawMessage `json:"rows"`
}

// stagedReviewTable lists every item of one declared array. Rows are grouped
// by the declared group (usually the file) and start with the item's index in
// the array, so its ref is items + "#" + index.
type stagedReviewTable struct {
	Items   string              `json:"items"`
	GroupBy string              `json:"groupBy"`
	Columns []string            `json:"columns"`
	Groups  []stagedReviewGroup `json:"groups"`
}

type stagedVerdictView struct {
	Delivery       string                        `json:"delivery"`
	Manifest       stagedManifestView            `json:"manifest"`
	Scanners       map[string]stagedScannerEntry `json:"scanners"`
	ItemReviews    []stagedReviewTable           `json:"itemReviews"`
	Strings        []string                      `json:"strings"`
	FullItemsScope string                        `json:"fullItemsScope"`
	// NotRepeated counts items that are listed in itemReviews and were
	// reviewed in full, but whose full text did not fit the verdict prompt.
	NotRepeated       int                 `json:"notRepeated"`
	FullItems         []stagedChunkItem   `json:"fullItems"`
	CrossItemConcerns []stagedConcernView `json:"crossItemConcerns"`
}

const (
	// A manifest cell holding exactly [<earlier cell>] is written as
	// "=[<earlier column>]"; SkillSpector repeats each location this way.
	stagedSameAsPrefix = "=["
	// Strings of at least this length that repeat across full items are
	// written once in "strings" and referenced as {"$s": index}.
	stagedSharedStringMin = 64
)

// canonicalRaw re-encodes a value with sorted keys, keeping each number's
// exact text.
func canonicalRaw(raw json.RawMessage) string {
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&value) != nil {
		return string(raw)
	}
	encoded, err := marshalStaged(value)
	if err != nil {
		return string(raw)
	}
	return string(encoded)
}

func (evidence *stagedEvidence) manifestColumns(specPath string, scanner string, specs []StagedItemSpec) []string {
	for _, spec := range specs {
		if spec.Scanner == scanner && spec.Path == specPath {
			return spec.Manifest
		}
	}
	return nil
}

func itemIndexFromRef(ref string) int {
	index, _ := strconv.Atoi(ref[strings.LastIndex(ref, "#")+1:])
	return index
}

func (evidence *stagedEvidence) renderVerdictView(specs []StagedItemSpec, manifestSHA string, chunks int, reviews map[string]stagedItemReview, concerns []stagedConcernView, requiredOnly bool) (string, error) {
	tables := []stagedReviewTable{}
	tableIndex := map[string]int{}
	groupIndex := map[string]map[string]int{}
	var full []stagedItem
	notRepeated := 0
	for _, item := range evidence.items {
		review, ok := reviews[item.ref]
		if !ok {
			return "", fmt.Errorf("no review recorded for %s", item.ref)
		}
		itemsPath := item.ref[:strings.LastIndex(item.ref, "#")]
		manifest := evidence.manifestColumns(item.specPath, item.scanner, specs)
		position, ok := tableIndex[itemsPath]
		if !ok {
			groupBy := ""
			for _, spec := range specs {
				if spec.Scanner == item.scanner && spec.Path == item.specPath {
					groupBy = spec.GroupBy
				}
			}
			position = len(tables)
			tableIndex[itemsPath] = position
			groupIndex[itemsPath] = map[string]int{}
			tables = append(tables, stagedReviewTable{
				Items:   itemsPath,
				GroupBy: groupBy,
				Columns: append([]string{"#", "assessment", "expected_for_purpose", "probability", "note"}, manifest...),
				Groups:  []stagedReviewGroup{},
			})
		}
		table := &tables[position]
		groupPosition, ok := groupIndex[itemsPath][item.group]
		if !ok {
			groupPosition = len(table.Groups)
			groupIndex[itemsPath][item.group] = groupPosition
			table.Groups = append(table.Groups, stagedReviewGroup{Group: item.group, Rows: [][]json.RawMessage{}})
		}
		row := make([]json.RawMessage, 0, 5+len(manifest))
		for _, value := range []any{itemIndexFromRef(item.ref), review.Assessment, review.ExpectedForPurpose, review.Probability, review.Note} {
			encoded, err := marshalStaged(value)
			if err != nil {
				return "", err
			}
			row = append(row, encoded)
		}
		cells := make([]string, len(manifest))
		for column, path := range manifest {
			value, found := lookupJSONPath(item.raw, strings.Split(path, "."))
			if !found {
				value = json.RawMessage("null")
			}
			cells[column] = canonicalRaw(value)
			cell := json.RawMessage(cells[column])
			for earlier := 0; earlier < column; earlier++ {
				if cells[column] == "["+cells[earlier]+"]" {
					encoded, _ := marshalStaged(stagedSameAsPrefix + manifest[earlier] + "]")
					cell = encoded
					break
				}
			}
			row = append(row, cell)
		}
		table.Groups[groupPosition].Rows = append(table.Groups[groupPosition].Rows, row)
		if requiredOnly && !requiresFullItem(review) {
			if needsFullItem(review) {
				notRepeated++
			}
		} else if needsFullItem(review) {
			full = append(full, item)
		}
	}
	strings, fullItems, err := shareRepeatedStrings(full)
	if err != nil {
		return "", err
	}
	if concerns == nil {
		concerns = []stagedConcernView{}
	}
	scope := fullItemsAll
	if requiredOnly {
		scope = fullItemsRequired
	}
	view := stagedVerdictView{
		FullItemsScope:    scope,
		NotRepeated:       notRepeated,
		Delivery:          judgeDeliveryStaged,
		Manifest:          stagedManifestView{SHA256: manifestSHA, Items: len(evidence.items), Chunks: chunks},
		Scanners:          evidence.context,
		ItemReviews:       tables,
		Strings:           strings,
		FullItems:         fullItems,
		CrossItemConcerns: concerns,
	}
	encoded, err := marshalStaged(view)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

// shareRepeatedStrings writes each long string that repeats across full items
// once, replacing it with {"$s": index}. An item that already uses the "$s"
// key is left unchanged so the substitution stays unambiguous.
func shareRepeatedStrings(items []stagedItem) ([]string, []stagedChunkItem, error) {
	decoded := make([]any, len(items))
	counts := map[string]int{}
	shareable := make([]bool, len(items))
	for index, item := range items {
		decoder := json.NewDecoder(bytes.NewReader(item.raw))
		decoder.UseNumber()
		if err := decoder.Decode(&decoded[index]); err != nil {
			return nil, nil, err
		}
		if usesSharedStringKey(decoded[index]) {
			continue
		}
		shareable[index] = true
		walkStrings(decoded[index], func(value string) {
			if utf8.RuneCountInString(value) >= stagedSharedStringMin {
				counts[value]++
			}
		})
	}
	table := []string{}
	ids := map[string]int{}
	for index := range items {
		if !shareable[index] {
			continue
		}
		walkStrings(decoded[index], func(value string) {
			if counts[value] >= 2 {
				if _, ok := ids[value]; !ok {
					ids[value] = len(table)
					table = append(table, value)
				}
			}
		})
	}
	out := make([]stagedChunkItem, 0, len(items))
	for index, item := range items {
		entry := stagedChunkItem{Ref: item.ref, Item: item.raw}
		shared := false
		if shareable[index] {
			walkStrings(decoded[index], func(value string) {
				if _, ok := ids[value]; ok {
					shared = true
				}
			})
		}
		if shared {
			encoded, err := marshalStaged(replaceSharedStrings(decoded[index], ids))
			if err != nil {
				return nil, nil, err
			}
			entry.Item, entry.SharedStrings = encoded, true
		}
		out = append(out, entry)
	}
	return table, out, nil
}

func usesSharedStringKey(value any) bool {
	switch typed := value.(type) {
	case map[string]any:
		if _, ok := typed["$s"]; ok {
			return true
		}
		for _, child := range typed {
			if usesSharedStringKey(child) {
				return true
			}
		}
	case []any:
		for _, child := range typed {
			if usesSharedStringKey(child) {
				return true
			}
		}
	}
	return false
}

// walkStrings visits string values in document order (object keys sorted).
func walkStrings(value any, visit func(string)) {
	switch typed := value.(type) {
	case string:
		visit(typed)
	case map[string]any:
		for _, key := range sortedKeys(typed) {
			walkStrings(typed[key], visit)
		}
	case []any:
		for _, child := range typed {
			walkStrings(child, visit)
		}
	}
}

func replaceSharedStrings(value any, ids map[string]int) any {
	switch typed := value.(type) {
	case string:
		if id, ok := ids[typed]; ok {
			return map[string]any{"$s": id}
		}
		return typed
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, child := range typed {
			out[key] = replaceSharedStrings(child, ids)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for index, child := range typed {
			out[index] = replaceSharedStrings(child, ids)
		}
		return out
	default:
		return value
	}
}

func promptSourceFromCommand(command string) (string, bool) {
	for _, match := range judgePlaceholderPattern.FindAllStringSubmatch(command, -1) {
		if match[1] == "prompt" {
			source := strings.TrimSpace(match[2])
			if source == "" {
				source = defaultJudgePromptPath
			}
			return source, true
		}
	}
	return "", false
}

func stagedFailure(code string, message string, record *StagedReviewRecord, input *JudgeInputRecord, started *bool) *JudgeResult {
	return &JudgeResult{
		Status:         "failed",
		CommandStarted: started,
		Error:          message,
		ErrorCode:      code,
		Review:         record,
		Input:          input,
	}
}

// runStagedJudge delivers evidence that did not fit a single prompt. It returns
// a failed result with a typed ErrorCode, never a verdict, when any part of the
// evidence cannot be delivered and accounted for.
func runStagedJudge(ctx context.Context, opts JudgeOptions, artifact Artifact, commands *boundCommandRunner, deadline time.Time, env map[string]string, sandboxMode string, single *judgeInputTooLargeError) (*JudgeResult, error) {
	limit := *opts.InputLimit
	input := &JudgeInputRecord{
		Delivery:              judgeDeliveryStaged,
		MaxChars:              limit.MaxChars,
		MaxEstimatedTokens:    limit.MaxEstimatedTokens,
		SingleChars:           single.chars,
		SingleEstimatedTokens: single.tokens,
	}
	staged := opts.StagedReview
	// Setup failures fail the judge closed with a typed code; cancellation is
	// still returned to the caller.
	setupFailure := func(err error) (*JudgeResult, error) {
		return stagedFailure(JudgeErrorStagedSetupFailed, "staged review setup failed: "+redactEnvValues(err.Error(), env), nil, input, boolPointer(false)), ctx.Err()
	}
	evidence, err := buildStagedEvidence(artifact, staged.Items)
	if err != nil {
		return setupFailure(err)
	}

	reviewSource, ok := promptSourceFromCommand(staged.Command)
	if !ok {
		return setupFailure(errors.New("staged review command must render its prompt with {{ prompt:<path> }}"))
	}
	state := &judgeCommandState{context: ctx, files: opts.Files}
	reviewTemplate, err := readJudgeSource(reviewSource, state)
	if err != nil {
		return setupFailure(err)
	}
	emptyEvidence, err := evidence.renderChunk(stagedChunk{}, 0, 0)
	if err != nil {
		return setupFailure(err)
	}
	basePrompt, err := renderPromptTemplateInputs(ctx, string(reviewTemplate), artifact, true, harnessInputs{reviewEvidence: &emptyEvidence})
	if err != nil {
		return setupFailure(err)
	}
	chunks, err := evidence.planStagedChunks(sizeOf(basePrompt), limit)
	if err != nil {
		return stagedFailure(JudgeErrorStagedEvidenceTooLarge, err.Error(), nil, input, boolPointer(false)), nil
	}

	record := &StagedReviewRecord{Items: len(evidence.items), Chunks: []StagedReviewChunk{}}
	chunkOf := make([]int, len(evidence.items))
	for chunkIndex, chunk := range chunks {
		for _, itemIndex := range chunk.items {
			chunkOf[itemIndex] = chunkIndex + 1
		}
	}
	for index, item := range evidence.items {
		record.Manifest = append(record.Manifest, StagedManifestItem{Ref: item.ref, SHA256: item.sha256, Chunk: chunkOf[index]})
	}
	if record.Manifest == nil {
		record.Manifest = []StagedManifestItem{}
	}
	manifestJSON, err := marshalStaged(record.Manifest)
	if err != nil {
		return setupFailure(err)
	}
	record.ManifestSHA256 = sha256Hex(string(manifestJSON))

	// Review chunks concurrently, each through its own bound runner, then
	// accept them strictly in chunk order.
	outcomes := make([]stagedChunkOutcome, len(chunks))
	runners := make([]*boundCommandRunner, len(chunks))
	slots := make(chan struct{}, maxConcurrentStagedReviews)
	var wait sync.WaitGroup
	for chunkIndex, chunk := range chunks {
		chunkEvidence, err := evidence.renderChunk(chunk, chunkIndex+1, len(chunks))
		if err != nil {
			return setupFailure(err)
		}
		refs := make([]string, 0, len(chunk.items))
		for _, itemIndex := range chunk.items {
			refs = append(refs, evidence.items[itemIndex].ref)
		}
		runners[chunkIndex] = &boundCommandRunner{ctx: commands.ctx, runner: commands.runner}
		wait.Add(1)
		go func(chunkIndex int, refs []string, chunkEvidence string) {
			defer wait.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			outcomes[chunkIndex] = reviewStagedChunk(ctx, opts, artifact, runners[chunkIndex], deadline, env, sandboxMode, limit, chunkIndex, len(chunks), refs, chunkEvidence)
		}(chunkIndex, refs, chunkEvidence)
	}
	wait.Wait()
	for _, runner := range runners {
		if runner.attempted {
			commands.attempted = true
		}
		if runner.failure != nil && commands.failure == nil {
			commands.failure = runner.failure
		}
	}

	reviews := make(map[string]stagedItemReview, len(evidence.items))
	var concerns []stagedConcernView
	for chunkIndex, outcome := range outcomes {
		record.Chunks = append(record.Chunks, outcome.record)
		if outcome.code != "" {
			// Every chunk's record is kept; the first failing chunk names
			// the typed failure.
			for _, later := range outcomes[chunkIndex+1:] {
				record.Chunks = append(record.Chunks, later.record)
			}
			return stagedFailure(outcome.code, outcome.message, record, input, outcome.record.CommandStarted), outcome.err
		}
		for _, item := range outcome.review.Items {
			reviews[item.Ref] = item
		}
		for _, concern := range outcome.review.CrossItemConcerns {
			concerns = append(concerns, stagedConcernView{Chunk: chunkIndex + 1, Refs: concern.Refs, Concern: concern.Concern})
		}
	}
	// Every item must have exactly one accepted review before a verdict.
	if len(reviews) != len(evidence.items) {
		return stagedFailure(JudgeErrorStagedReviewIncomplete, fmt.Sprintf("staged reviews cover %d of %d items", len(reviews), len(evidence.items)), record, input, boolPointer(true)), nil
	}
	sort.SliceStable(concerns, func(left, right int) bool { return concerns[left].Chunk < concerns[right].Chunk })
	// Repeat every item not cleared as expected when that fits. Otherwise
	// repeat only the items that decide between suspicious and malicious;
	// the rest stay listed, with their reviews, in itemReviews. If even
	// that does not fit, fail closed.
	var result *JudgeResult
	var view string
	for _, requiredOnly := range []bool{false, true} {
		view, err = evidence.renderVerdictView(staged.Items, record.ManifestSHA256, len(chunks), reviews, concerns, requiredOnly)
		if err != nil {
			return stagedFailure(JudgeErrorStagedReviewIncomplete, err.Error(), record, input, boolPointer(true)), nil
		}
		result, err = runJudgeAttempts(ctx, opts, artifact, commands, deadline, env, sandboxMode, harnessInputs{scannerResults: &view, inputLimit: &limit})
		var tooLarge *judgeInputTooLargeError
		if !errors.As(err, &tooLarge) {
			break
		}
		input.Chars, input.EstimatedTokens = tooLarge.chars, tooLarge.tokens
		if requiredOnly {
			return stagedFailure(JudgeErrorStagedSynthesisTooLarge, redactEnvValues(err.Error(), env), record, input, boolPointer(false)), nil
		}
	}
	if result == nil {
		return result, err
	}
	if result.Input != nil {
		input.Chars, input.EstimatedTokens = result.Input.Chars, result.Input.EstimatedTokens
	}
	result.Input = input
	result.Review = record
	if result.Status != "completed" {
		result.ErrorCode = JudgeErrorStagedVerdictFailed
		return result, err
	}
	result.stagedScannerResults = view
	return result, err
}

type stagedChunkOutcome struct {
	record  StagedReviewChunk
	review  stagedChunkReview
	code    string
	message string
	err     error
}

// reviewStagedChunk runs one review command, retrying once when it exits
// successfully with output that does not account for exactly its items.
func reviewStagedChunk(ctx context.Context, opts JudgeOptions, artifact Artifact, commands *boundCommandRunner, deadline time.Time, env map[string]string, sandboxMode string, limit JudgeInputLimit, chunkIndex int, chunkCount int, refs []string, chunkEvidence string) stagedChunkOutcome {
	refsJSON, _ := marshalStaged(refs)
	chunkRecord := StagedReviewChunk{Index: chunkIndex + 1, Items: len(refs), ItemsSHA256: sha256Hex(string(refsJSON)), Status: "failed"}
	label := fmt.Sprintf("staged review chunk %d of %d", chunkIndex+1, chunkCount)
	started := time.Now()
	fail := func(code string, message string, err error) stagedChunkOutcome {
		chunkRecord.DurationMs = time.Since(started).Milliseconds()
		return stagedChunkOutcome{record: chunkRecord, code: code, message: label + message, err: err}
	}
	var review stagedChunkReview
	var reviewErr string
	for attempt := 1; attempt <= maxStagedReviewAttempts; attempt++ {
		chunkRecord.Attempts = attempt
		outcome, err := runHarnessAttemptInputs(ctx, reviewHarness, opts.StagedReview.Command, opts.Files, true, artifact, commands, deadline, env, sandboxMode, harnessInputs{reviewEvidence: &chunkEvidence, inputLimit: &limit})
		if err != nil {
			chunkRecord.Error = redactEnvValues(err.Error(), env)
			chunkRecord.CommandStarted = boolPointer(false)
			var tooLarge *judgeInputTooLargeError
			if errors.As(err, &tooLarge) {
				chunkRecord.Chars, chunkRecord.EstimatedTokens = tooLarge.chars, tooLarge.tokens
				return fail(JudgeErrorStagedEvidenceTooLarge, ": "+chunkRecord.Error, nil)
			}
			return fail(JudgeErrorStagedReviewIncomplete, " could not start: "+chunkRecord.Error, err)
		}
		result := outcome.result
		chunkRecord.CommandStarted = result.CommandStarted
		chunkRecord.PromptSHA = result.PromptSHA
		chunkRecord.OutputSchemaSHA = result.OutputSchemaSHA
		if result.Input != nil {
			chunkRecord.Chars, chunkRecord.EstimatedTokens = result.Input.Chars, result.Input.EstimatedTokens
		}
		chunkRecord.Result = result.Result
		if result.Status != "completed" {
			reviewErr = result.Error
			if !outcome.retryable {
				break
			}
			continue
		}
		review, err = validateChunkReview(result.Result, refs)
		if err != nil {
			reviewErr = err.Error()
			continue
		}
		reviewErr = ""
		break
	}
	if failure := errors.Join(commands.failure, ctx.Err()); failure != nil {
		chunkRecord.Error = commandError(failure, reviewErr, env)
		return fail(JudgeErrorStagedReviewIncomplete, ": "+chunkRecord.Error, failure)
	}
	if reviewErr != "" {
		chunkRecord.Error = reviewErr
		return fail(JudgeErrorStagedReviewIncomplete, " did not account for its evidence: "+reviewErr, nil)
	}
	chunkRecord.Status = "completed"
	chunkRecord.DurationMs = time.Since(started).Milliseconds()
	return stagedChunkOutcome{record: chunkRecord, review: review}
}
