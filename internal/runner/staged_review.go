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
//     and the chunk review's assessment (untrusted model output);
//   - the complete raw item for every item that matches a declared severity
//     floor (independent of the reviewer) or that a review did not clear; and
//   - every cross-item concern a review raised.
//
// Items a review cleared and that are below the floor reach the verdict only
// as rows. Any part that cannot be represented within the declared limits
// fails the judge closed with a typed error code.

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
	// Defaults that bound the model calls a staged run may make.
	defaultMaxStagedChunks         = 8
	defaultMaxStagedItemsPerChunk  = 400
	defaultMaxSharedContextPercent = 25
	maxStagedReviewTextRunes       = 160
	maxStagedCrossItemConcerns     = 20
	maxStagedCrossItemConcernRefs  = 20

	// estimatedASCIIBytesPerToken applies to plain ASCII only, and it is an
	// estimate, not a bound: compact JSON of large SkillSpector reports
	// averages about 3.8 bytes per token (o200k), but adversarial ASCII
	// (random printable text, hex, punctuation) can run at 1.35-2. Raw
	// non-ASCII bytes and JSON \uXXXX escapes count one token per byte, which
	// bounds those bytes under byte-level BPE (scanner JSON usually carries
	// non-Latin text as \uXXXX escapes, which tokenize at about 3.5 tokens
	// each).
	estimatedASCIIBytesPerToken = 3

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
	size := sizeOf(prompt)
	return size.chars, size.tokens()
}

// estimateTokens estimates prompt tokens: plain ASCII bytes / 3 plus one
// token per byte of non-ASCII text or \uXXXX escapes. It is used only to size
// staged prompts; see estimatedASCIIBytesPerToken for its limits.
func estimateTokens(asciiBytes int, perByteBytes int) int {
	return (asciiBytes+estimatedASCIIBytesPerToken-1)/estimatedASCIIBytesPerToken + perByteBytes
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
	// MaxChunks bounds review commands per run (at most 8).
	MaxChunks int
	// MaxItemsPerChunk bounds items per review (at most 400).
	MaxItemsPerChunk int
	// MaxSharedContextPercent bounds the shared scanner context, which every
	// review repeats, as a share of the input limit (at most 25).
	MaxSharedContextPercent int
	// InputLimit bounds every staged review and staged verdict prompt. It
	// defaults to the judge's InputLimit, which only decides when to stage.
	InputLimit *JudgeInputLimit
	// VerdictCommand runs the staged verdict; it defaults to the judge
	// command. Single-prompt runs always use the judge command unchanged.
	VerdictCommand string
	// VerdictNotes is a prompt file rendered into {{ staged_notes }} of the
	// staged verdict prompt only.
	VerdictNotes string
}

// The defaults are also hard ceilings: a profile may lower them, never raise
// them, so a staged run makes at most 8 review calls (plus one retry each).
func boundedOption(value int, ceiling int) int {
	if value > 0 && value < ceiling {
		return value
	}
	return ceiling
}

func (options StagedReviewOptions) maxChunks() int {
	return boundedOption(options.MaxChunks, defaultMaxStagedChunks)
}

func (options StagedReviewOptions) maxItemsPerChunk() int {
	return boundedOption(options.MaxItemsPerChunk, defaultMaxStagedItemsPerChunk)
}

func (options StagedReviewOptions) maxSharedContextPercent() int {
	return boundedOption(options.MaxSharedContextPercent, defaultMaxSharedContextPercent)
}

// StagedFieldMatch matches an item whose string value at Path equals one of
// Values, ignoring case.
type StagedFieldMatch struct {
	Path   string
	Values []string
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
	// FullWhen is a deterministic floor: an item matching any rule reaches
	// the verdict in full whatever its review says.
	FullWhen []StagedFieldMatch
	// ShareKeys lists object keys whose long repeated string values may be
	// written once in the verdict view's strings table. Other strings, such
	// as code excerpts, always stay inline.
	ShareKeys []string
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
	// AttemptResults keeps every attempt's status, error and output,
	// including an invalid first review that a retry replaced.
	AttemptResults []JudgeAttempt `json:"attemptResults,omitempty"`
}

var reviewHarness = harnessKind{label: "Staged review", prefix: "review"}

type stagedItem struct {
	ref      string
	group    string
	raw      json.RawMessage
	sha256   string
	scanner  string
	specPath string
	// floor is set when the item matches its spec's FullWhen rules.
	floor bool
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
			item.floor = matchesAny(compacted, spec.FullWhen)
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

func matchesAny(raw json.RawMessage, rules []StagedFieldMatch) bool {
	for _, rule := range rules {
		value, ok := lookupJSONPath(raw, strings.Split(rule.Path, "."))
		if !ok {
			continue
		}
		var text string
		if json.Unmarshal(value, &text) != nil {
			continue
		}
		for _, want := range rule.Values {
			if strings.EqualFold(strings.TrimSpace(text), want) {
				return true
			}
		}
	}
	return false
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
	chars      int
	asciiBytes int
	otherBytes int
}

func sizeOf(value string) promptSize {
	size := promptSize{chars: utf8.RuneCountInString(value)}
	for index := 0; index < len(value); index++ {
		switch {
		case value[index] >= utf8.RuneSelf:
			size.otherBytes++
		case value[index] == '\\' && isUnicodeEscape(value[index:]):
			size.otherBytes += 6
			index += 5
		default:
			size.asciiBytes++
		}
	}
	return size
}

// isUnicodeEscape reports whether value starts with a JSON \uXXXX escape.
func isUnicodeEscape(value string) bool {
	if len(value) < 6 || value[1] != 'u' {
		return false
	}
	for _, digit := range value[2:6] {
		if !strings.ContainsRune("0123456789abcdefABCDEF", digit) {
			return false
		}
	}
	return true
}

func (size promptSize) plus(other promptSize) promptSize {
	return promptSize{chars: size.chars + other.chars, asciiBytes: size.asciiBytes + other.asciiBytes, otherBytes: size.otherBytes + other.otherBytes}
}

func (size promptSize) tokens() int {
	return estimateTokens(size.asciiBytes, size.otherBytes)
}

func (size promptSize) fits(limit JudgeInputLimit) bool {
	return limit.fits(size.chars, size.tokens())
}

// withinShare reports whether size is at most percent of every limit dimension.
func (size promptSize) withinShare(limit JudgeInputLimit, percent int) bool {
	if limit.MaxChars > 0 && size.chars*100 > limit.MaxChars*percent {
		return false
	}
	if limit.MaxEstimatedTokens > 0 && size.tokens()*100 > limit.MaxEstimatedTokens*percent {
		return false
	}
	return true
}

// planStagedChunks packs items into chunks in report order, keeping each group
// together unless it alone exceeds a chunk. base is the size of a review prompt
// with no items.
func (evidence *stagedEvidence) planStagedChunks(base promptSize, limit JudgeInputLimit, maxItems int) ([]stagedChunk, error) {
	slack := promptSize{chars: stagedChunkSlackBytes, asciiBytes: stagedChunkSlackBytes}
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
		return sizeOf(string(encoded)).plus(promptSize{chars: 1, asciiBytes: 1})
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
		if currentSize.plus(groupSize).fits(limit) && len(current.items)+len(members) <= maxItems {
			current.items = append(current.items, members...)
			currentSize = currentSize.plus(groupSize)
			continue
		}
		if empty.plus(groupSize).fits(limit) && len(members) <= maxItems {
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
			if !currentSize.plus(sizes[position]).fits(limit) || len(current.items) >= maxItems {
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
	if len(*strict.CrossItemConcerns) > maxStagedCrossItemConcerns {
		return review, fmt.Errorf("review lists more than %d cross-item concerns", maxStagedCrossItemConcerns)
	}
	for position, item := range *strict.Items {
		if item.Ref == nil || item.Assessment == nil || item.ExpectedForPurpose == nil || item.Probability == nil || item.Note == nil {
			return review, fmt.Errorf("review item %d lacks a required field", position)
		}
		if utf8.RuneCountInString(*item.Note) > maxStagedReviewTextRunes {
			return review, fmt.Errorf("review item %d has a note over %d characters", position, maxStagedReviewTextRunes)
		}
		review.Items = append(review.Items, stagedItemReview{Ref: *item.Ref, Assessment: *item.Assessment, ExpectedForPurpose: *item.ExpectedForPurpose, Probability: *item.Probability, Note: *item.Note})
	}
	for position, concern := range *strict.CrossItemConcerns {
		if concern.Refs == nil || concern.Concern == nil {
			return review, fmt.Errorf("cross-item concern %d lacks a required field", position)
		}
		if utf8.RuneCountInString(*concern.Concern) > maxStagedReviewTextRunes || len(*concern.Refs) > maxStagedCrossItemConcernRefs {
			return review, fmt.Errorf("cross-item concern %d is over %d characters or %d refs", position, maxStagedReviewTextRunes, maxStagedCrossItemConcernRefs)
		}
		review.CrossItemConcerns = append(review.CrossItemConcerns, stagedConcern{Refs: *concern.Refs, Concern: *concern.Concern})
	}
	return review, nil
}

// validateChunkReview checks that a review accounts for exactly the items in
// its chunk, once each, with a recognized assessment and bounded text.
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

// needsFullItem reports whether the verdict prompt must repeat an item in
// full: every item at or above the declared severity floor, whatever its
// review says, and every item a review did not clear as expected,
// low-probability behavior. There is no partial fallback: if these items do
// not all fit, the judge fails closed with staged_synthesis_too_large.
func needsFullItem(item stagedItem, review stagedItemReview) bool {
	return item.floor || review.Assessment != "expected" || !review.ExpectedForPurpose || review.Probability >= 0.5
}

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
// the array, so its ref is items + "#" + index. Every cell of a column named in
// SameAs is either true (a one-element list holding the same row's value of
// the named column) or {"value": <actual>}, so scanner text cannot forge it.
type stagedReviewTable struct {
	Items   string              `json:"items"`
	GroupBy string              `json:"groupBy"`
	Columns []string            `json:"columns"`
	SameAs  map[string]string   `json:"sameAs"`
	Groups  []stagedReviewGroup `json:"groups"`
}

type stagedVerdictView struct {
	Delivery          string                        `json:"delivery"`
	Manifest          stagedManifestView            `json:"manifest"`
	Scanners          map[string]stagedScannerEntry `json:"scanners"`
	ItemReviews       []stagedReviewTable           `json:"itemReviews"`
	Strings           []string                      `json:"strings"`
	FullItems         []stagedChunkItem             `json:"fullItems"`
	CrossItemConcerns []stagedConcernView           `json:"crossItemConcerns"`
}

// Strings of at least this many characters that repeat across full items, at
// a declared ShareKeys key, are written once in "strings" and referenced as
// {"$s": index}.
const stagedSharedStringMin = 64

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

func specFor(specs []StagedItemSpec, scanner string, path string) StagedItemSpec {
	for _, spec := range specs {
		if spec.Scanner == scanner && spec.Path == path {
			return spec
		}
	}
	return StagedItemSpec{}
}

func itemIndexFromRef(ref string) int {
	index, _ := strconv.Atoi(ref[strings.LastIndex(ref, "#")+1:])
	return index
}

type stagedTableRows struct {
	itemsPath string
	spec      StagedItemSpec
	groups    []string
	byGroup   map[string][][]string
	reviews   map[string][][]json.RawMessage
}

func (evidence *stagedEvidence) renderVerdictView(specs []StagedItemSpec, manifestSHA string, chunks int, reviews map[string]stagedItemReview, concerns []stagedConcernView) (string, error) {
	var order []*stagedTableRows
	tables := map[string]*stagedTableRows{}
	var full []stagedItem
	// Items a review related in a cross-item concern keep their full text so
	// the verdict can weigh the combination itself.
	concerned := map[string]bool{}
	for _, concern := range concerns {
		for _, ref := range concern.Refs {
			concerned[ref] = true
		}
	}
	for _, item := range evidence.items {
		review, ok := reviews[item.ref]
		if !ok {
			return "", fmt.Errorf("no review recorded for %s", item.ref)
		}
		itemsPath := item.ref[:strings.LastIndex(item.ref, "#")]
		table, ok := tables[itemsPath]
		if !ok {
			table = &stagedTableRows{itemsPath: itemsPath, spec: specFor(specs, item.scanner, item.specPath), byGroup: map[string][][]string{}, reviews: map[string][][]json.RawMessage{}}
			tables[itemsPath] = table
			order = append(order, table)
		}
		if _, seen := table.byGroup[item.group]; !seen {
			table.groups = append(table.groups, item.group)
			table.byGroup[item.group] = [][]string{}
		}
		reviewCells := make([]json.RawMessage, 0, 5)
		for _, value := range []any{itemIndexFromRef(item.ref), review.Assessment, review.ExpectedForPurpose, review.Probability, review.Note} {
			encoded, err := marshalStaged(value)
			if err != nil {
				return "", err
			}
			reviewCells = append(reviewCells, encoded)
		}
		cells := make([]string, len(table.spec.Manifest))
		for column, path := range table.spec.Manifest {
			value, found := lookupJSONPath(item.raw, strings.Split(path, "."))
			if !found {
				value = json.RawMessage("null")
			}
			cells[column] = canonicalRaw(value)
		}
		table.byGroup[item.group] = append(table.byGroup[item.group], cells)
		table.reviews[item.group] = append(table.reviews[item.group], reviewCells)
		if needsFullItem(item, review) || concerned[item.ref] {
			full = append(full, item)
		}
	}
	rendered := make([]stagedReviewTable, 0, len(order))
	for _, table := range order {
		rendered = append(rendered, table.render())
	}
	strings, fullItems, err := shareRepeatedStrings(full, specs)
	if err != nil {
		return "", err
	}
	if concerns == nil {
		concerns = []stagedConcernView{}
	}
	view := stagedVerdictView{
		Delivery:          judgeDeliveryStaged,
		Manifest:          stagedManifestView{SHA256: manifestSHA, Items: len(evidence.items), Chunks: chunks},
		Scanners:          evidence.context,
		ItemReviews:       rendered,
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

// render writes the table. A manifest column becomes a SameAs column of an
// earlier column when at least half its rows hold exactly [that column's
// value]; SkillSpector repeats each location as its only occurrence.
func (table *stagedTableRows) render() stagedReviewTable {
	manifest := table.spec.Manifest
	sameAs := map[int]int{}
	total := 0
	for _, rows := range table.byGroup {
		total += len(rows)
	}
	for column := range manifest {
		for earlier := 0; earlier < column; earlier++ {
			if _, used := sameAs[earlier]; used {
				continue
			}
			matches := 0
			for _, rows := range table.byGroup {
				for _, cells := range rows {
					if cells[column] == "["+cells[earlier]+"]" {
						matches++
					}
				}
			}
			if total > 0 && matches*2 >= total {
				sameAs[column] = earlier
				break
			}
		}
	}
	out := stagedReviewTable{
		Items:   table.itemsPath,
		GroupBy: table.spec.GroupBy,
		Columns: append([]string{"#", "assessment", "expected_for_purpose", "probability", "note"}, manifest...),
		SameAs:  map[string]string{},
		Groups:  []stagedReviewGroup{},
	}
	for column, earlier := range sameAs {
		out.SameAs[manifest[column]] = manifest[earlier]
	}
	for _, group := range table.groups {
		rows := [][]json.RawMessage{}
		for position, cells := range table.byGroup[group] {
			row := append([]json.RawMessage{}, table.reviews[group][position]...)
			for column, cell := range cells {
				earlier, wrapped := sameAs[column]
				switch {
				case !wrapped:
					row = append(row, json.RawMessage(cell))
				case cell == "["+cells[earlier]+"]":
					row = append(row, json.RawMessage("true"))
				default:
					row = append(row, json.RawMessage(`{"value":`+cell+`}`))
				}
			}
			rows = append(rows, row)
		}
		out.Groups = append(out.Groups, stagedReviewGroup{Group: group, Rows: rows})
	}
	return out
}

// shareRepeatedStrings writes each long string that repeats across full items
// at a declared ShareKeys key once, replacing it with {"$s": index}. Items so
// rewritten are marked sharedStrings; any other item is verbatim. An item that
// already uses the "$s" key is never rewritten.
func shareRepeatedStrings(items []stagedItem, specs []StagedItemSpec) ([]string, []stagedChunkItem, error) {
	decoded := make([]any, len(items))
	keys := make([]map[string]bool, len(items))
	counts := map[string]int{}
	shareable := make([]bool, len(items))
	for index, item := range items {
		decoder := json.NewDecoder(bytes.NewReader(item.raw))
		decoder.UseNumber()
		if err := decoder.Decode(&decoded[index]); err != nil {
			return nil, nil, err
		}
		keys[index] = map[string]bool{}
		for _, key := range specFor(specs, item.scanner, item.specPath).ShareKeys {
			keys[index][key] = true
		}
		if len(keys[index]) == 0 || usesSharedStringKey(decoded[index]) {
			continue
		}
		shareable[index] = true
		walkKeyedStrings(decoded[index], keys[index], func(value string) {
			if utf8.RuneCountInString(value) >= stagedSharedStringMin {
				counts[value]++
			}
		})
	}
	table := []string{}
	ids := map[string]int{}
	out := make([]stagedChunkItem, 0, len(items))
	for index, item := range items {
		entry := stagedChunkItem{Ref: item.ref, Item: item.raw}
		if shareable[index] {
			shared := false
			walkKeyedStrings(decoded[index], keys[index], func(value string) {
				if counts[value] >= 2 {
					shared = true
					if _, ok := ids[value]; !ok {
						ids[value] = len(table)
						table = append(table, value)
					}
				}
			})
			if shared {
				encoded, err := marshalStaged(replaceKeyedStrings(decoded[index], keys[index], ids))
				if err != nil {
					return nil, nil, err
				}
				entry.Item, entry.SharedStrings = encoded, true
			}
		}
		out = append(out, entry)
	}
	return table, out, nil
}

// walkKeyedStrings visits string values held directly under one of keys, in
// document order (object keys sorted).
func walkKeyedStrings(value any, keys map[string]bool, visit func(string)) {
	switch typed := value.(type) {
	case map[string]any:
		for _, key := range sortedKeys(typed) {
			if text, ok := typed[key].(string); ok && keys[key] {
				visit(text)
				continue
			}
			walkKeyedStrings(typed[key], keys, visit)
		}
	case []any:
		for _, child := range typed {
			walkKeyedStrings(child, keys, visit)
		}
	}
}

func replaceKeyedStrings(value any, keys map[string]bool, ids map[string]int) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, child := range typed {
			if text, ok := child.(string); ok && keys[key] {
				if id, shared := ids[text]; shared {
					out[key] = map[string]any{"$s": id}
					continue
				}
			}
			out[key] = replaceKeyedStrings(child, keys, ids)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for index, child := range typed {
			out[index] = replaceKeyedStrings(child, keys, ids)
		}
		return out
	default:
		return value
	}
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
// evidence cannot be delivered and accounted for within the declared limits.
func runStagedJudge(ctx context.Context, opts JudgeOptions, artifact Artifact, commands *boundCommandRunner, deadline time.Time, env map[string]string, sandboxMode string, single *judgeInputTooLargeError) (*JudgeResult, error) {
	limit := *opts.InputLimit
	if opts.StagedReview.InputLimit != nil {
		limit = *opts.StagedReview.InputLimit
	}
	verdictOpts := opts
	if opts.StagedReview.VerdictCommand != "" {
		verdictOpts.Command = opts.StagedReview.VerdictCommand
	}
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
	notStarted := func(code string, message string) (*JudgeResult, error) {
		return stagedFailure(code, message, nil, input, boolPointer(false)), nil
	}
	evidence, err := buildStagedEvidence(artifact, staged.Items)
	if err != nil {
		return setupFailure(err)
	}
	reviewTemplate, err := commandPromptTemplate(staged.Command, opts.Files, ctx)
	if err != nil {
		return setupFailure(err)
	}
	verdictTemplate, err := commandPromptTemplate(verdictOpts.Command, opts.Files, ctx)
	if err != nil {
		return setupFailure(err)
	}
	var stagedNotes *string
	if path := opts.StagedReview.VerdictNotes; path != "" {
		content, err := readJudgeSource(path, &judgeCommandState{context: ctx, files: opts.Files})
		if err != nil {
			return setupFailure(err)
		}
		// The template carries "\n{{ staged_notes }}\n" between paragraphs.
		notes := "\n" + strings.TrimRight(string(content), "\n") + "\n"
		stagedNotes = &notes
	}
	emptyEvidence, err := evidence.renderChunk(stagedChunk{}, 0, 0)
	if err != nil {
		return setupFailure(err)
	}
	basePrompt, err := renderPromptTemplateInputs(ctx, reviewTemplate, artifact, true, harnessInputs{reviewEvidence: &emptyEvidence})
	if err != nil {
		return setupFailure(err)
	}
	// Every review repeats the shared context, so it must leave most of each
	// prompt for items; otherwise padding it would multiply review calls.
	base := sizeOf(basePrompt)
	if percent := staged.maxSharedContextPercent(); !base.withinShare(limit, percent) {
		return notStarted(JudgeErrorStagedEvidenceTooLarge, fmt.Sprintf("the shared scanner context (%d characters, ~%d estimated tokens) is over %d%% of the input limit", base.chars, base.tokens(), percent))
	}
	// Deterministic floor first: items at or above the declared severity
	// reach the verdict in full whatever the reviews say. If they cannot fit
	// even with every other item cleared, fail before any model call.
	floorReviews := make(map[string]stagedItemReview, len(evidence.items))
	for _, item := range evidence.items {
		floorReviews[item.ref] = stagedItemReview{Ref: item.ref, Assessment: "expected", ExpectedForPurpose: true}
	}
	floorView, err := evidence.renderVerdictView(staged.Items, "", 0, floorReviews, nil)
	if err != nil {
		return setupFailure(err)
	}
	floorPrompt, err := renderPromptTemplateInputs(ctx, verdictTemplate, artifact, true, harnessInputs{scannerResults: &floorView, stagedNotes: stagedNotes})
	if err != nil {
		return setupFailure(err)
	}
	if floor := sizeOf(floorPrompt); !floor.fits(limit) {
		input.Chars, input.EstimatedTokens = floor.chars, floor.tokens()
		return notStarted(JudgeErrorStagedSynthesisTooLarge, fmt.Sprintf("the findings at or above the severity floor need a verdict prompt of at least %d characters (~%d estimated tokens) to be shown in full, over the input limit; no review was started", floor.chars, floor.tokens()))
	}
	chunks, err := evidence.planStagedChunks(base, limit, staged.maxItemsPerChunk())
	if err != nil {
		return notStarted(JudgeErrorStagedEvidenceTooLarge, err.Error())
	}
	if maxChunks := staged.maxChunks(); len(chunks) > maxChunks {
		return notStarted(JudgeErrorStagedEvidenceTooLarge, fmt.Sprintf("the evidence needs %d review chunks, over the limit of %d", len(chunks), maxChunks))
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

	outcomes, failed, err := reviewStagedChunks(ctx, opts, artifact, commands, deadline, env, sandboxMode, limit, evidence, chunks)
	if err != nil && failed < 0 && ctx.Err() == nil {
		return setupFailure(err)
	}
	started := false
	for _, outcome := range outcomes {
		record.Chunks = append(record.Chunks, outcome.record)
		// Unknown (nil) counts as started once an attempt ran.
		if outcome.record.Attempts > 0 && (outcome.record.CommandStarted == nil || *outcome.record.CommandStarted) {
			started = true
		}
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return stagedFailure(JudgeErrorStagedReviewIncomplete, "staged review was cancelled: "+ctxErr.Error(), record, input, boolPointer(started)), ctxErr
	}
	if failed >= 0 {
		outcome := outcomes[failed]
		return stagedFailure(outcome.code, outcome.message, record, input, boolPointer(started)), err
	}
	reviews := make(map[string]stagedItemReview, len(evidence.items))
	var concerns []stagedConcernView
	for chunkIndex, outcome := range outcomes {
		for _, item := range outcome.review.Items {
			reviews[item.Ref] = item
		}
		for _, concern := range outcome.review.CrossItemConcerns {
			concerns = append(concerns, stagedConcernView{Chunk: chunkIndex + 1, Refs: concern.Refs, Concern: concern.Concern})
		}
	}
	// Every item must have exactly one accepted review before a verdict.
	if len(reviews) != len(evidence.items) {
		return stagedFailure(JudgeErrorStagedReviewIncomplete, fmt.Sprintf("staged reviews cover %d of %d items", len(reviews), len(evidence.items)), record, input, boolPointer(started)), nil
	}
	sort.SliceStable(concerns, func(left, right int) bool { return concerns[left].Chunk < concerns[right].Chunk })
	// The verdict must see every floor item and every item not cleared in
	// full. If those items do not all fit one prompt, fail closed.
	view, err := evidence.renderVerdictView(staged.Items, record.ManifestSHA256, len(chunks), reviews, concerns)
	if err != nil {
		return stagedFailure(JudgeErrorStagedReviewIncomplete, err.Error(), record, input, boolPointer(started)), nil
	}
	result, err := runJudgeAttempts(ctx, verdictOpts, artifact, commands, deadline, env, sandboxMode, harnessInputs{scannerResults: &view, stagedNotes: stagedNotes, inputLimit: &limit})
	var tooLarge *judgeInputTooLargeError
	if errors.As(err, &tooLarge) {
		input.Chars, input.EstimatedTokens = tooLarge.chars, tooLarge.tokens
		return stagedFailure(JudgeErrorStagedSynthesisTooLarge, "staged verdict prompt cannot hold every flagged item in full: "+redactEnvValues(err.Error(), env), record, input, boolPointer(started)), nil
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

// commandPromptTemplate reads the prompt template a command renders through
// {{ prompt:<path> }}.
func commandPromptTemplate(command string, files map[string][]byte, ctx context.Context) (string, error) {
	source, ok := promptSourceFromCommand(command)
	if !ok {
		return "", errors.New("staged judge commands must render their prompt with {{ prompt:<path> }}")
	}
	template, err := readJudgeSource(source, &judgeCommandState{context: ctx, files: files})
	if err != nil {
		return "", err
	}
	return string(template), nil
}

// reviewStagedChunks reviews chunks concurrently, each through its own bound
// runner. The first chunk that fails stops the rest: queued chunks never
// start and running ones are cancelled when the runner supports it. It
// returns every chunk's outcome in chunk order and the index of the first
// failure, or -1.
func reviewStagedChunks(ctx context.Context, opts JudgeOptions, artifact Artifact, commands *boundCommandRunner, deadline time.Time, env map[string]string, sandboxMode string, limit JudgeInputLimit, evidence *stagedEvidence, chunks []stagedChunk) ([]stagedChunkOutcome, int, error) {
	reviewCtx, cancel := ctx, context.CancelFunc(func() {})
	if _, cancellable := commands.runner.(ContextCommandRunner); cancellable {
		reviewCtx, cancel = context.WithCancel(ctx)
	}
	defer cancel()
	outcomes := make([]stagedChunkOutcome, len(chunks))
	runners := make([]*boundCommandRunner, len(chunks))
	slots := make(chan struct{}, maxConcurrentStagedReviews)
	var mutex sync.Mutex
	failed := -1
	var wait sync.WaitGroup
	for chunkIndex, chunk := range chunks {
		chunkEvidence, err := evidence.renderChunk(chunk, chunkIndex+1, len(chunks))
		if err != nil {
			cancel()
			wait.Wait()
			return outcomes, -1, err
		}
		refs := make([]string, 0, len(chunk.items))
		for _, itemIndex := range chunk.items {
			refs = append(refs, evidence.items[itemIndex].ref)
		}
		runners[chunkIndex] = &boundCommandRunner{ctx: reviewCtx, runner: commands.runner}
		wait.Add(1)
		go func(chunkIndex int, refs []string, chunkEvidence string) {
			defer wait.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			mutex.Lock()
			stopped := failed >= 0
			mutex.Unlock()
			if stopped {
				outcomes[chunkIndex] = cancelledChunk(chunkIndex, refs, "not started: an earlier chunk failed")
				return
			}
			outcome := reviewStagedChunk(reviewCtx, opts, artifact, runners[chunkIndex], deadline, env, sandboxMode, limit, chunkIndex, len(chunks), refs, chunkEvidence)
			mutex.Lock()
			if outcome.code != "" {
				if failed < 0 {
					failed = chunkIndex
					cancel()
				} else if ctx.Err() == nil {
					// Stopped because another chunk failed first.
					outcome.record.Status = "cancelled"
				}
			}
			mutex.Unlock()
			outcomes[chunkIndex] = outcome
		}(chunkIndex, refs, chunkEvidence)
	}
	wait.Wait()
	for _, runner := range runners {
		if runner.attempted {
			commands.attempted = true
		}
	}
	// Only the caller's cancellation is a run failure; cancelling siblings
	// after a typed chunk failure is not.
	if err := ctx.Err(); err != nil {
		commands.failure = errors.Join(commands.failure, err)
		return outcomes, failed, err
	}
	if failed >= 0 {
		return outcomes, failed, outcomes[failed].err
	}
	return outcomes, -1, nil
}

func cancelledChunk(chunkIndex int, refs []string, reason string) stagedChunkOutcome {
	refsJSON, _ := marshalStaged(refs)
	return stagedChunkOutcome{record: StagedReviewChunk{Index: chunkIndex + 1, Items: len(refs), ItemsSHA256: sha256Hex(string(refsJSON)), CommandStarted: boolPointer(false), Status: "cancelled", Error: reason}}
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
		attemptStarted := time.Now()
		outcome, err := runHarnessAttemptInputs(ctx, reviewHarness, opts.StagedReview.Command, opts.Files, true, artifact, commands, deadline, env, sandboxMode, harnessInputs{reviewEvidence: &chunkEvidence, inputLimit: &limit})
		if err != nil {
			chunkRecord.Error = redactEnvValues(err.Error(), env)
			if attempt == 1 {
				chunkRecord.CommandStarted = boolPointer(false)
			}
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
		attemptRecord := JudgeAttempt{CommandStarted: result.CommandStarted, Status: result.Status, Error: result.Error, Result: result.Result}
		if result.Status != "completed" {
			reviewErr = result.Error
			attemptRecord.DurationMs = time.Since(attemptStarted).Milliseconds()
			chunkRecord.AttemptResults = append(chunkRecord.AttemptResults, attemptRecord)
			if !outcome.retryable {
				break
			}
			continue
		}
		review, err = validateChunkReview(result.Result, refs)
		attemptRecord.DurationMs = time.Since(attemptStarted).Milliseconds()
		if err != nil {
			reviewErr = err.Error()
			attemptRecord.Status, attemptRecord.Error = "invalid", reviewErr
			chunkRecord.AttemptResults = append(chunkRecord.AttemptResults, attemptRecord)
			continue
		}
		chunkRecord.AttemptResults = append(chunkRecord.AttemptResults, attemptRecord)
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
