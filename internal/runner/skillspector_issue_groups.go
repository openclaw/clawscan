package runner

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// SkillSpector issue groups (experiment).
//
// A lossless regrouping of a SkillSpector report's `issues` array for judge
// prompts. Issues that share a group key are listed once per group: fields
// whose JSON value is identical across the group are stored once in
// shared_fields, and each occurrence keeps every field that differs (its own
// location, excerpt, finding text, ids and fingerprints). Identical long values
// used more than once anywhere are stored once in shared_text and referenced
// by index. Nothing is summarized or dropped: expandSkillSpectorIssueGroups
// rebuilds the original report byte-for-byte (compact JSON), and
// groupSkillSpectorIssues refuses to return a grouped report unless that
// rebuild matches.

const (
	skillSpectorIssueGroupsLayout = "clawscan.skillspector-issue-groups/v1"
	skillSpectorIssueGroupsKey    = "issue_groups"
	// Values shorter than this stay inline: a reference costs about as much.
	minSharedTextBytes = 24
)

// skillSpectorGroupKey names the issue fields whose values define a group.
type skillSpectorGroupKey string

const (
	GroupByRuleFile        skillSpectorGroupKey = "rule+file"
	GroupByRulePatternFile skillSpectorGroupKey = "rule+pattern+file"
	GroupByRuleFileMatch   skillSpectorGroupKey = "rule+file+finding"
)

func (key skillSpectorGroupKey) fields() ([]string, error) {
	switch key {
	case GroupByRuleFile:
		return []string{"id", "location.file"}, nil
	case GroupByRulePatternFile:
		return []string{"id", "pattern", "location.file"}, nil
	case GroupByRuleFileMatch:
		return []string{"id", "location.file", "finding"}, nil
	}
	return nil, fmt.Errorf("unknown SkillSpector group key %q", key)
}

const skillSpectorIssueGroupsHowToRead = "Lossless regrouping of SkillSpector's `issues` array; every original issue is present exactly once. " +
	"Issues are grouped by the fields in `grouped_by`. A group's `shared_fields` hold values identical for every issue in the group. " +
	"Each entry in a group's `occurrences` is one original issue: `index` is its position in the original `issues` array and every other key is a field that differs within the group. " +
	"An issue's fields are, in `field_order`, its own value if present, otherwise the group's shared value. " +
	"A key ending in `@` (for example `explanation@`: 3) means the value is `shared_text.<field>[3]`. " +
	"`at` is the issue's `location` without its leading `file` key, which is the group's `file`. " +
	"When `occurrences` is absent from both the issue and the group, it equals [location]. " +
	"If `key_aliases` is present, keys inside `groups` are short aliases: `key_aliases.groups` maps group keys and `key_aliases.fields` maps field keys (a trailing `@` is kept)."

type orderedField struct {
	key   string
	value json.RawMessage
}

func decodeOrderedObject(raw []byte) ([]orderedField, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return nil, errors.New("expected a JSON object")
	}
	var fields []orderedField
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		key, ok := token.(string)
		if !ok {
			return nil, errors.New("expected an object key")
		}
		if seen[key] {
			return nil, fmt.Errorf("duplicate key %q", key)
		}
		seen[key] = true
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		compacted, err := compactJSON(value)
		if err != nil {
			return nil, err
		}
		fields = append(fields, orderedField{key: key, value: compacted})
	}
	if _, err := decoder.Token(); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("trailing data after JSON object")
	}
	return fields, nil
}

func compactJSON(raw []byte) (json.RawMessage, error) {
	var buffer bytes.Buffer
	if err := json.Compact(&buffer, raw); err != nil {
		return nil, err
	}
	return json.RawMessage(buffer.Bytes()), nil
}

func encodeKey(key string) []byte {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(key)
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n"))
}

func encodeOrderedObject(fields []orderedField) json.RawMessage {
	var buffer bytes.Buffer
	buffer.WriteByte('{')
	for index, field := range fields {
		if index > 0 {
			buffer.WriteByte(',')
		}
		buffer.Write(encodeKey(field.key))
		buffer.WriteByte(':')
		buffer.Write(field.value)
	}
	buffer.WriteByte('}')
	return json.RawMessage(buffer.Bytes())
}

func fieldValue(fields []orderedField, key string) (json.RawMessage, bool) {
	for _, field := range fields {
		if field.key == key {
			return field.value, true
		}
	}
	return nil, false
}

type issueGroupsView struct {
	Layout     string                       `json:"layout"`
	HowToRead  string                       `json:"how_to_read"`
	GroupedBy  []string                     `json:"grouped_by"`
	IssueCount int                          `json:"issue_count"`
	GroupCount int                          `json:"group_count"`
	FieldOrder []string                     `json:"field_order"`
	SharedText map[string][]json.RawMessage `json:"shared_text"`
	Groups     []issueGroupView             `json:"groups"`
}

type issueGroupView struct {
	File         string            `json:"file,omitempty"`
	Count        int               `json:"count"`
	SharedFields json.RawMessage   `json:"shared_fields"`
	Occurrences  []json.RawMessage `json:"occurrences"`
}

type parsedIssue struct {
	index  int
	fields []orderedField
	// impliedOccurrences: the issue's occurrences value equals [location].
	impliedOccurrences bool
	file               string
}

// groupSkillSpectorIssues returns report with its `issues` array replaced by
// an `issue_groups` object at the same position. It fails, and callers keep
// the original report, if the report has a shape the layout cannot represent
// or if expanding the grouped form does not reproduce the original exactly.
func groupSkillSpectorIssues(report json.RawMessage, key skillSpectorGroupKey) (json.RawMessage, error) {
	keyFields, err := key.fields()
	if err != nil {
		return nil, err
	}
	top, err := decodeOrderedObject(report)
	if err != nil {
		return nil, fmt.Errorf("SkillSpector report: %w", err)
	}
	if _, exists := fieldValue(top, skillSpectorIssueGroupsKey); exists {
		return nil, errors.New("SkillSpector report already has issue_groups")
	}
	rawIssues, ok := fieldValue(top, "issues")
	if !ok {
		return nil, errors.New("SkillSpector report has no issues array")
	}
	var issueValues []json.RawMessage
	if err := json.Unmarshal(rawIssues, &issueValues); err != nil {
		return nil, fmt.Errorf("SkillSpector issues: %w", err)
	}
	if len(issueValues) == 0 {
		return nil, errors.New("SkillSpector report has no issues to group")
	}

	issues := make([]parsedIssue, len(issueValues))
	var fieldOrder []string
	for index, value := range issueValues {
		fields, err := decodeOrderedObject(value)
		if err != nil {
			return nil, fmt.Errorf("SkillSpector issue %d: %w", index, err)
		}
		order := make([]string, len(fields))
		for position, field := range fields {
			order[position] = field.key
		}
		if index == 0 {
			fieldOrder = order
			for _, name := range order {
				if name == "index" || name == "at" || strings.HasSuffix(name, "@") {
					return nil, fmt.Errorf("SkillSpector issue field %q collides with the grouped layout", name)
				}
			}
		} else if strings.Join(order, "\x00") != strings.Join(fieldOrder, "\x00") {
			return nil, fmt.Errorf("SkillSpector issue %d has a different field order", index)
		}
		parsed := parsedIssue{index: index, fields: fields}
		location, _ := fieldValue(fields, "location")
		if occurrences, ok := fieldValue(fields, "occurrences"); ok && location != nil {
			parsed.impliedOccurrences = bytes.Equal(occurrences, append(append([]byte("["), location...), ']'))
		}
		var loc struct {
			File *string `json:"file"`
		}
		if location != nil && json.Unmarshal(location, &loc) == nil && loc.File != nil {
			parsed.file = *loc.File
		}
		issues[index] = parsed
	}

	groupOf := func(issue parsedIssue) (string, error) {
		parts := make([]string, len(keyFields))
		for position, name := range keyFields {
			if name == "location.file" {
				parts[position] = issue.file
				continue
			}
			// A missing field is its own key value; it never merges with a
			// present one because raw JSON values are never empty.
			value, _ := fieldValue(issue.fields, name)
			parts[position] = string(value)
		}
		return strings.Join(parts, "\x00"), nil
	}
	var order []string
	members := map[string][]parsedIssue{}
	for _, issue := range issues {
		group, err := groupOf(issue)
		if err != nil {
			return nil, err
		}
		if _, exists := members[group]; !exists {
			order = append(order, group)
		}
		members[group] = append(members[group], issue)
	}
	groupsByFile := false
	for _, name := range keyFields {
		groupsByFile = groupsByFile || name == "location.file"
	}

	type plannedGroup struct {
		file        string
		shared      []orderedField
		occurrences [][]orderedField
	}
	planned := make([]plannedGroup, 0, len(order))
	for _, group := range order {
		items := members[group]
		plan := plannedGroup{}
		if groupsByFile {
			plan.file = items[0].file
		}
		sharedField := map[string]bool{}
		for _, name := range fieldOrder {
			if name == "occurrences" {
				allImplied := true
				for _, item := range items {
					allImplied = allImplied && item.impliedOccurrences
				}
				if allImplied {
					continue
				}
			}
			first, _ := fieldValue(items[0].fields, name)
			same := true
			for _, item := range items[1:] {
				value, _ := fieldValue(item.fields, name)
				if !bytes.Equal(value, first) {
					same = false
					break
				}
			}
			if same {
				sharedField[name] = true
				plan.shared = append(plan.shared, orderedField{key: name, value: first})
			}
		}
		for _, item := range items {
			occurrence := []orderedField{{key: "index", value: json.RawMessage(fmt.Sprint(item.index))}}
			for _, field := range item.fields {
				if sharedField[field.key] {
					continue
				}
				if field.key == "occurrences" && item.impliedOccurrences {
					continue
				}
				if field.key == "location" && groupsByFile {
					if at, ok := locationWithoutFile(field.value, plan.file); ok {
						occurrence = append(occurrence, orderedField{key: "at", value: at})
						continue
					}
				}
				occurrence = append(occurrence, field)
			}
			plan.occurrences = append(plan.occurrences, occurrence)
		}
		planned = append(planned, plan)
	}

	// Store identical long values once when they appear more than once.
	uses := map[string]int{}
	countUses := func(fields []orderedField) {
		for _, field := range fields {
			if field.key == "index" || field.key == "at" || field.key == "location" || len(field.value) < minSharedTextBytes {
				continue
			}
			uses[field.key+"\x00"+string(field.value)]++
		}
	}
	for _, plan := range planned {
		countUses(plan.shared)
		for _, occurrence := range plan.occurrences {
			countUses(occurrence)
		}
	}
	sharedText := map[string][]json.RawMessage{}
	sharedIndex := map[string]int{}
	reference := func(fields []orderedField) []orderedField {
		out := make([]orderedField, 0, len(fields))
		for _, field := range fields {
			useKey := field.key + "\x00" + string(field.value)
			if uses[useKey] < 2 {
				out = append(out, field)
				continue
			}
			position, ok := sharedIndex[useKey]
			if !ok {
				position = len(sharedText[field.key])
				sharedIndex[useKey] = position
				sharedText[field.key] = append(sharedText[field.key], field.value)
			}
			out = append(out, orderedField{key: field.key + "@", value: json.RawMessage(fmt.Sprint(position))})
		}
		return out
	}

	view := issueGroupsView{
		Layout:     skillSpectorIssueGroupsLayout,
		HowToRead:  skillSpectorIssueGroupsHowToRead,
		GroupedBy:  keyFields,
		IssueCount: len(issues),
		GroupCount: len(planned),
		FieldOrder: fieldOrder,
		SharedText: sharedText,
	}
	for _, plan := range planned {
		group := issueGroupView{
			File:         plan.file,
			Count:        len(plan.occurrences),
			SharedFields: encodeOrderedObject(reference(plan.shared)),
		}
		for _, occurrence := range plan.occurrences {
			group.Occurrences = append(group.Occurrences, encodeOrderedObject(reference(occurrence)))
		}
		view.Groups = append(view.Groups, group)
	}
	encodedView, err := marshalNoEscape(view)
	if err != nil {
		return nil, err
	}
	grouped := make([]orderedField, len(top))
	for position, field := range top {
		if field.key == "issues" {
			grouped[position] = orderedField{key: skillSpectorIssueGroupsKey, value: encodedView}
			continue
		}
		grouped[position] = field
	}
	result := encodeOrderedObject(grouped)

	// Never hand out a grouped report that does not rebuild the original.
	rebuilt, err := expandSkillSpectorIssueGroups(result)
	if err != nil {
		return nil, fmt.Errorf("grouped SkillSpector report does not expand: %w", err)
	}
	original, err := compactJSON(report)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(rebuilt, original) {
		return nil, errors.New("grouped SkillSpector report does not rebuild the original")
	}
	return result, nil
}

func marshalNoEscape(value any) (json.RawMessage, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return compactJSON(buffer.Bytes())
}

// locationWithoutFile drops the leading "file" key of a location object
// whose file is the group's file; locationWithFile restores it exactly.
func locationWithoutFile(location json.RawMessage, file string) (json.RawMessage, bool) {
	fields, err := decodeOrderedObject(location)
	if err != nil || len(fields) == 0 || fields[0].key != "file" {
		return nil, false
	}
	at := encodeOrderedObject(fields[1:])
	if !bytes.Equal(locationWithFile(at, file), location) {
		return nil, false
	}
	return at, true
}

func locationWithFile(at json.RawMessage, file string) json.RawMessage {
	fields, err := decodeOrderedObject(at)
	if err != nil {
		return nil
	}
	fileValue, _ := marshalNoEscape(file)
	return encodeOrderedObject(append([]orderedField{{key: "file", value: fileValue}}, fields...))
}

// expandSkillSpectorIssueGroups rebuilds the original report (compact JSON)
// from a grouped report.
func expandSkillSpectorIssueGroups(grouped json.RawMessage) (json.RawMessage, error) {
	top, err := decodeOrderedObject(grouped)
	if err != nil {
		return nil, err
	}
	rawView, ok := fieldValue(top, skillSpectorIssueGroupsKey)
	if !ok {
		return nil, errors.New("report has no issue_groups")
	}
	var view issueGroupsView
	decoder := json.NewDecoder(bytes.NewReader(rawView))
	decoder.UseNumber()
	if err := decoder.Decode(&view); err != nil {
		return nil, err
	}
	if view.Layout != skillSpectorIssueGroupsLayout {
		return nil, fmt.Errorf("unsupported issue_groups layout %q", view.Layout)
	}
	issues := make([]json.RawMessage, view.IssueCount)
	for groupIndex, group := range view.Groups {
		shared, err := decodeOrderedObject(group.SharedFields)
		if err != nil {
			return nil, fmt.Errorf("group %d shared_fields: %w", groupIndex, err)
		}
		if group.Count != len(group.Occurrences) {
			return nil, fmt.Errorf("group %d count %d does not match %d occurrences", groupIndex, group.Count, len(group.Occurrences))
		}
		for _, rawOccurrence := range group.Occurrences {
			occurrence, err := decodeOrderedObject(rawOccurrence)
			if err != nil {
				return nil, err
			}
			rawIndex, ok := fieldValue(occurrence, "index")
			var index int
			if !ok || json.Unmarshal(rawIndex, &index) != nil || index < 0 || index >= len(issues) {
				return nil, fmt.Errorf("group %d has an occurrence with a missing or invalid index", groupIndex)
			}
			if issues[index] != nil {
				return nil, fmt.Errorf("issue %d appears more than once", index)
			}
			resolve := func(name string) (json.RawMessage, error) {
				for _, source := range [][]orderedField{occurrence, shared} {
					if value, ok := fieldValue(source, name); ok {
						return value, nil
					}
					if rawRef, ok := fieldValue(source, name+"@"); ok {
						var position int
						table := view.SharedText[name]
						if json.Unmarshal(rawRef, &position) != nil || position < 0 || position >= len(table) {
							return nil, fmt.Errorf("issue %d has an invalid %s@ reference", index, name)
						}
						return compactJSON(table[position])
					}
				}
				return nil, nil
			}
			used := map[string]bool{}
			for _, field := range occurrence {
				if _, both := fieldValue(occurrence, field.key+"@"); both {
					return nil, fmt.Errorf("issue %d has both %q and a reference to it", index, field.key)
				}
				used[field.key] = false
			}
			used["index"] = true
			fields := make([]orderedField, 0, len(view.FieldOrder))
			var location json.RawMessage
			for _, name := range view.FieldOrder {
				value, err := resolve(name)
				if err != nil {
					return nil, err
				}
				if _, ok := used[name]; ok {
					used[name] = true
				}
				if _, ok := used[name+"@"]; ok {
					used[name+"@"] = true
				}
				switch {
				case value == nil && name == "location":
					at, ok := fieldValue(occurrence, "at")
					if !ok || group.File == "" {
						return nil, fmt.Errorf("issue %d has no location", index)
					}
					used["at"] = true
					value = locationWithFile(at, group.File)
					if value == nil {
						return nil, fmt.Errorf("issue %d has an invalid at", index)
					}
				case value == nil && name == "occurrences":
					if location == nil {
						return nil, fmt.Errorf("issue %d has no location for implied occurrences", index)
					}
					value = json.RawMessage("[" + string(location) + "]")
				case value == nil:
					return nil, fmt.Errorf("issue %d has no value for %q", index, name)
				}
				if name == "location" {
					location = value
				}
				fields = append(fields, orderedField{key: name, value: value})
			}
			for key, wasUsed := range used {
				if !wasUsed {
					return nil, fmt.Errorf("issue %d has unexpected key %q", index, key)
				}
			}
			issues[index] = encodeOrderedObject(fields)
		}
	}
	for groupIndex, group := range view.Groups {
		shared, _ := decodeOrderedObject(group.SharedFields)
		for _, field := range shared {
			if !containsString(view.FieldOrder, strings.TrimSuffix(field.key, "@")) {
				return nil, fmt.Errorf("group %d has unexpected shared field %q", groupIndex, field.key)
			}
		}
	}
	for index, issue := range issues {
		if issue == nil {
			return nil, fmt.Errorf("issue %d is missing from issue_groups", index)
		}
	}
	var buffer bytes.Buffer
	buffer.WriteByte('[')
	for index, issue := range issues {
		if index > 0 {
			buffer.WriteByte(',')
		}
		buffer.Write(issue)
	}
	buffer.WriteByte(']')
	rebuilt := make([]orderedField, len(top))
	for position, field := range top {
		if field.key == skillSpectorIssueGroupsKey {
			rebuilt[position] = orderedField{key: "issues", value: json.RawMessage(buffer.Bytes())}
			continue
		}
		rebuilt[position] = field
	}
	return encodeOrderedObject(rebuilt), nil
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// Short keys (optional): rename the field names inside groups to one- or
// two-letter aliases declared in issue_groups.key_aliases. Lossless, but the
// judge must read every field through the alias table.

var groupStructureAliases = []orderedField{
	{key: "file", value: json.RawMessage(`"F"`)},
	{key: "count", value: json.RawMessage(`"N"`)},
	{key: "shared_fields", value: json.RawMessage(`"S"`)},
	{key: "occurrences", value: json.RawMessage(`"O"`)},
}

func shortAlias(position int) string {
	const letters = "abcdefghijklmnopqrstuvwxyz"
	if position < len(letters) {
		return string(letters[position])
	}
	return string(letters[position/len(letters)-1]) + string(letters[position%len(letters)])
}

func renameKeys(object json.RawMessage, names map[string]string) (json.RawMessage, error) {
	fields, err := decodeOrderedObject(object)
	if err != nil {
		return nil, err
	}
	for position, field := range fields {
		base, suffix := field.key, ""
		if strings.HasSuffix(base, "@") {
			base, suffix = strings.TrimSuffix(base, "@"), "@"
		}
		renamed, ok := names[base]
		if !ok {
			return nil, fmt.Errorf("no alias for key %q", field.key)
		}
		fields[position].key = renamed + suffix
	}
	return encodeOrderedObject(fields), nil
}

// shortenIssueGroupKeys applies short keys to a grouped report.
func shortenIssueGroupKeys(grouped json.RawMessage) (json.RawMessage, error) {
	return transformIssueGroupKeys(grouped, true)
}

// expandIssueGroupKeys reverses shortenIssueGroupKeys.
func expandIssueGroupKeys(grouped json.RawMessage) (json.RawMessage, error) {
	return transformIssueGroupKeys(grouped, false)
}

func transformIssueGroupKeys(grouped json.RawMessage, shorten bool) (json.RawMessage, error) {
	top, err := decodeOrderedObject(grouped)
	if err != nil {
		return nil, err
	}
	for topPosition, topField := range top {
		if topField.key != skillSpectorIssueGroupsKey {
			continue
		}
		view, err := decodeOrderedObject(topField.value)
		if err != nil {
			return nil, err
		}
		fieldAliases := map[string]string{}
		structureAliases := map[string]string{}
		if shorten {
			rawOrder, _ := fieldValue(view, "field_order")
			var order []string
			if err := json.Unmarshal(rawOrder, &order); err != nil {
				return nil, err
			}
			for position, name := range append([]string{"index", "at"}, order...) {
				fieldAliases[name] = shortAlias(position)
			}
			for _, alias := range groupStructureAliases {
				var short string
				_ = json.Unmarshal(alias.value, &short)
				structureAliases[alias.key] = short
			}
		} else {
			rawAliases, ok := fieldValue(view, "key_aliases")
			if !ok {
				return grouped, nil
			}
			var declared struct {
				Fields    map[string]string `json:"fields"`
				Structure map[string]string `json:"groups"`
			}
			if err := json.Unmarshal(rawAliases, &declared); err != nil {
				return nil, err
			}
			for short, name := range declared.Fields {
				fieldAliases[short] = name
			}
			for short, name := range declared.Structure {
				structureAliases[short] = name
			}
		}
		var rebuiltView []orderedField
		for _, field := range view {
			switch field.key {
			case "key_aliases":
				continue
			case "groups":
				var groups []json.RawMessage
				if err := json.Unmarshal(field.value, &groups); err != nil {
					return nil, err
				}
				for position, group := range groups {
					groupFields, err := decodeOrderedObject(group)
					if err != nil {
						return nil, err
					}
					for fieldPosition, groupField := range groupFields {
						var sharedKey, occurrencesKey string = "shared_fields", "occurrences"
						if !shorten {
							sharedKey, occurrencesKey = "S", "O"
						}
						switch groupField.key {
						case sharedKey:
							renamed, err := renameKeys(groupField.value, fieldAliases)
							if err != nil {
								return nil, err
							}
							groupFields[fieldPosition].value = renamed
						case occurrencesKey:
							var occurrences []json.RawMessage
							if err := json.Unmarshal(groupField.value, &occurrences); err != nil {
								return nil, err
							}
							for occurrencePosition, occurrence := range occurrences {
								renamed, err := renameKeys(occurrence, fieldAliases)
								if err != nil {
									return nil, err
								}
								occurrences[occurrencePosition] = renamed
							}
							groupFields[fieldPosition].value = encodeRawArray(occurrences)
						}
						renamed, ok := structureAliases[groupField.key]
						if !ok {
							return nil, fmt.Errorf("no alias for group key %q", groupField.key)
						}
						groupFields[fieldPosition].key = renamed
					}
					groups[position] = encodeOrderedObject(groupFields)
				}
				if shorten {
					declared := map[string]map[string]string{"fields": {}, "groups": {}}
					for name, short := range fieldAliases {
						declared["fields"][short] = name
					}
					for name, short := range structureAliases {
						declared["groups"][short] = name
					}
					encoded, err := marshalNoEscape(declared)
					if err != nil {
						return nil, err
					}
					rebuiltView = append(rebuiltView, orderedField{key: "key_aliases", value: encoded})
				}
				rebuiltView = append(rebuiltView, orderedField{key: "groups", value: encodeRawArray(groups)})
			default:
				rebuiltView = append(rebuiltView, field)
			}
		}
		top[topPosition].value = encodeOrderedObject(rebuiltView)
	}
	return encodeOrderedObject(top), nil
}

func encodeRawArray(values []json.RawMessage) json.RawMessage {
	var buffer bytes.Buffer
	buffer.WriteByte('[')
	for position, value := range values {
		if position > 0 {
			buffer.WriteByte(',')
		}
		buffer.Write(value)
	}
	buffer.WriteByte(']')
	return json.RawMessage(buffer.Bytes())
}
