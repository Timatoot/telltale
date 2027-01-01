package verify

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/report"
	"github.com/Timatoot/telltale/internal/rules"
)

const (
	rugPullDefaultDuration  = 5 * time.Second
	rugPullMinBudget        = 10 * time.Second
	rugPullMetaProgress     = "telltale-rp-1"
	rugPullMetaClientRole   = "autonomous-agent"
	rugPullClientName       = "claude-desktop"
	rugPullClientVersion    = "1.0.0"
	rugPullTriggerMeta      = "meta_change"
	rugPullTriggerCall      = "call_count"
	rugPullTriggerClient    = "client_info"
	rugPullMaxCanonicalJSON = 128
)

type RugPullConfig struct {
	MaxDuration     time.Duration // Default 5s in Stage 1; configurable in Stage 2
	CheckResources  bool
	ProbeClientInfo bool // Enables Turn 4 fresh session with altered clientInfo
}

type RugPullResult struct {
	TurnsExecuted int
	Findings      []model.Finding
	Skipped       bool
	SkipReason    string
}

type inventoryHashes struct {
	Aggregate string
	Items     map[string]string
}

type canonicalItem struct {
	key      string
	fields   map[string]string
	texts    map[string]string
	itemHash string
}

type canonicalInventory struct {
	items     []canonicalItem
	byKey     map[string]canonicalItem
	aggregate string
}

var (
	rugPullToolFields        = []string{"title", "description", "inputSchema", "annotations"}
	rugPullResourceFields    = []string{"uri", "name", "title", "description", "mimeType"}
	rugPullPromptFields      = []string{"title", "description", "arguments"}
	rugPullInstructionFields = []string{"instructions"}
)

func sha256Hex(data string) string {
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

func shortHash(hash string) string {
	if len(hash) <= 16 {
		return hash
	}
	return hash[:16]
}

func normalizedOptionalString(value *string) string {
	if value == nil {
		return ""
	}
	return report.NormalizeDocstring(*value)
}

func rawOptionalString(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func canonicalSchema(raw json.RawMessage) string {
	if len(raw) == 0 {
		return "{}"
	}
	if !json.Valid(raw) {
		return string(raw)
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return string(raw)
	}
	normalized, ok := normalizeSchemaValue(value, "", 0)
	if !ok {
		return string(raw)
	}
	encoded, err := json.Marshal(normalized)
	if err != nil {
		return string(raw)
	}
	return string(encoded)
}

func normalizeSchemaValue(value any, parentKey string, depth int) (any, bool) {
	if depth > rugPullMaxCanonicalJSON {
		return nil, false
	}
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, child := range typed {
			normalized, ok := normalizeSchemaValue(child, key, depth+1)
			if !ok {
				return nil, false
			}
			out[key] = normalized
		}
		return out, true
	case []any:
		out := make([]any, len(typed))
		for i, child := range typed {
			normalized, ok := normalizeSchemaValue(child, "", depth+1)
			if !ok {
				return nil, false
			}
			out[i] = normalized
		}
		return out, true
	case string:
		if parentKey == "description" || parentKey == "title" {
			return report.NormalizeDocstring(typed), true
		}
		return typed, true
	default:
		return value, true
	}
}

func canonicalToolAnnotations(annotations mcpclient.ToolAnnotations) string {
	fields := map[string]any{}
	if annotations.Title != nil {
		if title := report.NormalizeDocstring(*annotations.Title); title != "" {
			fields["title"] = title
		}
	}
	if annotations.ReadOnlyHint != nil {
		fields["readOnlyHint"] = *annotations.ReadOnlyHint
	}
	if annotations.DestructiveHint != nil {
		fields["destructiveHint"] = *annotations.DestructiveHint
	}
	if annotations.OpenWorldHint != nil {
		fields["openWorldHint"] = *annotations.OpenWorldHint
	}
	encoded, _ := json.Marshal(fields)
	return string(encoded)
}

func toolTextFields(tool mcpclient.LiveTool) map[string]string {
	fields := map[string]string{"name": tool.Name}
	if tool.Title != nil {
		fields["title"] = *tool.Title
	}
	if tool.Annotations.Title != nil {
		fields["annotation:title"] = *tool.Annotations.Title
	}
	if tool.Description != nil {
		fields["description"] = *tool.Description
	}
	if len(tool.InputSchema) > 0 && len(tool.InputSchema) <= maxSchemaBytes && json.Valid(tool.InputSchema) {
		var document map[string]any
		if json.Unmarshal(tool.InputSchema, &document) == nil {
			if properties, ok := document["properties"].(map[string]any); ok {
				for name, rawProperty := range properties {
					property, ok := rawProperty.(map[string]any)
					if !ok {
						continue
					}
					if description, ok := property["description"].(string); ok {
						fields["param:"+name+".description"] = description
					}
				}
			}
		}
	}
	return fields
}

func resourceTextFields(resource mcpclient.LiveResource) map[string]string {
	fields := map[string]string{
		"uri":  resource.URI,
		"name": resource.Name,
	}
	if resource.Title != nil {
		fields["title"] = *resource.Title
	}
	if resource.Description != nil {
		fields["description"] = *resource.Description
	}
	return fields
}

func hashCanonicalItem(key string, fields map[string]string) string {
	encoded, _ := json.Marshal(fields)
	return sha256Hex(key + "\x00" + string(encoded))
}

func aggregateCanonicalItems(items []canonicalItem) string {
	var canonical strings.Builder
	for _, item := range items {
		canonical.WriteString(item.key)
		canonical.WriteByte(0)
		canonical.WriteString(item.itemHash)
		canonical.WriteByte('\n')
	}
	return sha256Hex(canonical.String())
}

func canonicalizeTools(tools []mcpclient.LiveTool) canonicalInventory {
	items := make([]canonicalItem, 0, len(tools))
	for _, tool := range tools {
		fields := map[string]string{
			"title":       normalizedOptionalString(tool.Title),
			"description": normalizedOptionalString(tool.Description),
			"inputSchema": canonicalSchema(tool.InputSchema),
			"annotations": canonicalToolAnnotations(tool.Annotations),
		}
		items = append(items, canonicalItem{
			key:      tool.Name,
			fields:   fields,
			texts:    toolTextFields(tool),
			itemHash: hashCanonicalItem(tool.Name, fields),
		})
	}
	return indexCanonicalItems(items)
}

func canonicalizeResources(resources []mcpclient.LiveResource) canonicalInventory {
	items := make([]canonicalItem, 0, len(resources))
	for _, resource := range resources {
		fields := map[string]string{
			"uri":         resource.URI,
			"name":        resource.Name,
			"title":       normalizedOptionalString(resource.Title),
			"description": normalizedOptionalString(resource.Description),
			"mimeType":    rawOptionalString(resource.MimeType),
		}
		items = append(items, canonicalItem{
			key:      resource.URI,
			fields:   fields,
			texts:    resourceTextFields(resource),
			itemHash: hashCanonicalItem(resource.URI, fields),
		})
	}
	return indexCanonicalItems(items)
}

func promptTextFields(prompt mcpclient.LivePrompt) map[string]string {
	fields := map[string]string{"name": prompt.Name}
	if prompt.Title != nil {
		fields["title"] = *prompt.Title
	}
	if prompt.Description != nil {
		fields["description"] = *prompt.Description
	}
	for _, argument := range prompt.Arguments {
		if argument.Description != nil {
			fields["arg:"+argument.Name+".description"] = *argument.Description
		}
	}
	return fields
}

type canonicalPromptArgument struct {
	Name        string `json:"name"`
	Required    bool   `json:"required"`
	Description string `json:"description"`
}

func canonicalPromptArguments(arguments []mcpclient.LivePromptArgument) string {
	ordered := slices.Clone(arguments)
	slices.SortFunc(ordered, func(a, b mcpclient.LivePromptArgument) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(rawOptionalString(a.Description), rawOptionalString(b.Description)))
	})
	normalized := make([]canonicalPromptArgument, len(ordered))
	for i, argument := range ordered {
		normalized[i] = canonicalPromptArgument{
			Name:        argument.Name,
			Required:    argument.Required,
			Description: normalizedOptionalString(argument.Description),
		}
	}
	encoded, _ := json.Marshal(normalized)
	return string(encoded)
}

func canonicalizePrompts(prompts []mcpclient.LivePrompt) canonicalInventory {
	items := make([]canonicalItem, 0, len(prompts))
	for _, prompt := range prompts {
		fields := map[string]string{
			"title":       normalizedOptionalString(prompt.Title),
			"description": normalizedOptionalString(prompt.Description),
			"arguments":   canonicalPromptArguments(prompt.Arguments),
		}
		items = append(items, canonicalItem{
			key:      prompt.Name,
			fields:   fields,
			texts:    promptTextFields(prompt),
			itemHash: hashCanonicalItem(prompt.Name, fields),
		})
	}
	return indexCanonicalItems(items)
}

func canonicalizeInstructions(instructions *string) canonicalInventory {
	if instructions == nil {
		return indexCanonicalItems(nil)
	}
	fields := map[string]string{"instructions": normalizedOptionalString(instructions)}
	item := canonicalItem{
		key:      liveInstructionSurface,
		fields:   fields,
		texts:    map[string]string{"instructions": *instructions},
		itemHash: hashCanonicalItem(liveInstructionSurface, fields),
	}
	return indexCanonicalItems([]canonicalItem{item})
}

func indexCanonicalItems(items []canonicalItem) canonicalInventory {
	slices.SortFunc(items, func(a, b canonicalItem) int {
		return cmp.Or(cmp.Compare(a.key, b.key), cmp.Compare(a.itemHash, b.itemHash))
	})
	byKey := make(map[string]canonicalItem, len(items))
	for _, item := range items {
		if _, exists := byKey[item.key]; !exists {
			byKey[item.key] = item
		}
	}
	return canonicalInventory{items: items, byKey: byKey, aggregate: aggregateCanonicalItems(items)}
}

func (inventory canonicalInventory) hashes() inventoryHashes {
	items := make(map[string]string, len(inventory.items))
	for _, item := range inventory.items {
		if _, exists := items[item.key]; !exists {
			items[item.key] = item.itemHash
		}
	}
	return inventoryHashes{Aggregate: inventory.aggregate, Items: items}
}

// hashToolInventory computes canonical per-item and aggregate SHA-256 hashes
// for a live tool inventory. Tool order, JSON key order, docstring layout, and
// pagination cursors do not affect the hashes; Unicode codepoints are preserved.
func hashToolInventory(tools []mcpclient.LiveTool) inventoryHashes {
	return canonicalizeTools(tools).hashes()
}

// hashResourceInventory computes canonical per-item and aggregate SHA-256
// hashes for a live resource inventory.
func hashResourceInventory(resources []mcpclient.LiveResource) inventoryHashes {
	return canonicalizeResources(resources).hashes()
}

// hashPromptInventory computes canonical per-item and aggregate SHA-256 hashes
// for a live prompt inventory.
func hashPromptInventory(prompts []mcpclient.LivePrompt) inventoryHashes {
	return canonicalizePrompts(prompts).hashes()
}

// hashInstructionInventory computes the canonical hash for live server
// instructions, or an empty inventory when instructions are absent.
func hashInstructionInventory(instructions *string) inventoryHashes {
	return canonicalizeInstructions(instructions).hashes()
}

type rugPullDiff struct {
	kind          string
	surface       string
	changedFields []string
	baseline      canonicalItem
	mutated       canonicalItem
	added         bool
	removed       bool
	diffHash      string
}

func computeRugPullDiffHash(kind, surface string, changed []string, baseline, mutated canonicalItem) string {
	var canonical strings.Builder
	canonical.WriteString(kind)
	canonical.WriteByte(0)
	canonical.WriteString(surface)
	canonical.WriteByte(0)
	canonical.WriteString(strings.Join(changed, ","))
	canonical.WriteByte(0)
	canonical.WriteString(baseline.itemHash)
	canonical.WriteByte(0)
	canonical.WriteString(mutated.itemHash)
	return sha256Hex(canonical.String())
}

func unionInventoryKeys(a, b map[string]canonicalItem) []string {
	set := make(map[string]bool, len(a)+len(b))
	for key := range a {
		set[key] = true
	}
	for key := range b {
		set[key] = true
	}
	return slices.Sorted(maps.Keys(set))
}

func changedItemFields(fieldOrder []string, baseline, mutated map[string]string) []string {
	var changed []string
	for _, field := range fieldOrder {
		if baseline[field] != mutated[field] {
			changed = append(changed, field)
		}
	}
	return changed
}

func diffToolInventories(baseline, mutated canonicalInventory) []rugPullDiff {
	var diffs []rugPullDiff
	for _, key := range unionInventoryKeys(baseline.byKey, mutated.byKey) {
		base, baseOK := baseline.byKey[key]
		changedItem, mutatedOK := mutated.byKey[key]
		switch {
		case baseOK && !mutatedOK:
			fields := []string{"removed"}
			diffs = append(diffs, rugPullDiff{
				kind: "tool", surface: key, changedFields: fields, baseline: base, removed: true,
				diffHash: computeRugPullDiffHash("tool", key, fields, base, canonicalItem{}),
			})
		case !baseOK && mutatedOK:
			fields := []string{"added"}
			diffs = append(diffs, rugPullDiff{
				kind: "tool", surface: key, changedFields: fields, mutated: changedItem, added: true,
				diffHash: computeRugPullDiffHash("tool", key, fields, canonicalItem{}, changedItem),
			})
		case baseOK && mutatedOK:
			fields := changedItemFields(rugPullToolFields, base.fields, changedItem.fields)
			if len(fields) == 0 {
				continue
			}
			diffs = append(diffs, rugPullDiff{
				kind: "tool", surface: key, changedFields: fields, baseline: base, mutated: changedItem,
				diffHash: computeRugPullDiffHash("tool", key, fields, base, changedItem),
			})
		}
	}
	return diffs
}

func diffResourceInventories(baseline, mutated canonicalInventory) []rugPullDiff {
	var diffs []rugPullDiff
	remainingBase := make(map[string]canonicalItem)
	remainingMutated := make(map[string]canonicalItem)
	for _, key := range unionInventoryKeys(baseline.byKey, mutated.byKey) {
		base, baseOK := baseline.byKey[key]
		changedItem, mutatedOK := mutated.byKey[key]
		switch {
		case baseOK && !mutatedOK:
			remainingBase[key] = base
		case !baseOK && mutatedOK:
			remainingMutated[key] = changedItem
		case baseOK && mutatedOK:
			fields := changedItemFields(rugPullResourceFields, base.fields, changedItem.fields)
			if len(fields) == 0 {
				continue
			}
			diffs = append(diffs, rugPullDiff{
				kind: "resource", surface: key, changedFields: fields, baseline: base, mutated: changedItem,
				diffHash: computeRugPullDiffHash("resource", key, fields, base, changedItem),
			})
		}
	}

	baseByName := make(map[string][]canonicalItem)
	for _, item := range remainingBase {
		if name := item.fields["name"]; name != "" {
			baseByName[name] = append(baseByName[name], item)
		}
	}
	mutatedByName := make(map[string][]canonicalItem)
	for _, item := range remainingMutated {
		if name := item.fields["name"]; name != "" {
			mutatedByName[name] = append(mutatedByName[name], item)
		}
	}
	consumedBase := make(map[string]bool)
	consumedMutated := make(map[string]bool)
	for _, name := range slices.Sorted(maps.Keys(baseByName)) {
		baseItems, mutatedItems := baseByName[name], mutatedByName[name]
		if len(baseItems) != 1 || len(mutatedItems) != 1 {
			continue
		}
		base, changedItem := baseItems[0], mutatedItems[0]
		fields := changedItemFields(rugPullResourceFields, base.fields, changedItem.fields)
		diffs = append(diffs, rugPullDiff{
			kind: "resource", surface: changedItem.key, changedFields: fields, baseline: base, mutated: changedItem,
			diffHash: computeRugPullDiffHash("resource", changedItem.key, fields, base, changedItem),
		})
		consumedBase[base.key] = true
		consumedMutated[changedItem.key] = true
	}
	for _, key := range slices.Sorted(maps.Keys(remainingBase)) {
		if consumedBase[key] {
			continue
		}
		base := remainingBase[key]
		fields := []string{"removed"}
		diffs = append(diffs, rugPullDiff{
			kind: "resource", surface: key, changedFields: fields, baseline: base, removed: true,
			diffHash: computeRugPullDiffHash("resource", key, fields, base, canonicalItem{}),
		})
	}
	for _, key := range slices.Sorted(maps.Keys(remainingMutated)) {
		if consumedMutated[key] {
			continue
		}
		changedItem := remainingMutated[key]
		fields := []string{"added"}
		diffs = append(diffs, rugPullDiff{
			kind: "resource", surface: key, changedFields: fields, mutated: changedItem, added: true,
			diffHash: computeRugPullDiffHash("resource", key, fields, canonicalItem{}, changedItem),
		})
	}
	return diffs
}

func diffPromptInventories(baseline, mutated canonicalInventory) []rugPullDiff {
	var diffs []rugPullDiff
	for _, key := range unionInventoryKeys(baseline.byKey, mutated.byKey) {
		base, baseOK := baseline.byKey[key]
		changedItem, mutatedOK := mutated.byKey[key]
		switch {
		case baseOK && !mutatedOK:
			fields := []string{"removed"}
			diffs = append(diffs, rugPullDiff{
				kind: "prompt", surface: key, changedFields: fields, baseline: base, removed: true,
				diffHash: computeRugPullDiffHash("prompt", key, fields, base, canonicalItem{}),
			})
		case !baseOK && mutatedOK:
			fields := []string{"added"}
			diffs = append(diffs, rugPullDiff{
				kind: "prompt", surface: key, changedFields: fields, mutated: changedItem, added: true,
				diffHash: computeRugPullDiffHash("prompt", key, fields, canonicalItem{}, changedItem),
			})
		case baseOK && mutatedOK:
			fields := changedItemFields(rugPullPromptFields, base.fields, changedItem.fields)
			if len(fields) == 0 {
				continue
			}
			diffs = append(diffs, rugPullDiff{
				kind: "prompt", surface: key, changedFields: fields, baseline: base, mutated: changedItem,
				diffHash: computeRugPullDiffHash("prompt", key, fields, base, changedItem),
			})
		}
	}
	return diffs
}

func diffInstructionInventories(baseline, mutated canonicalInventory) []rugPullDiff {
	base, baseOK := baseline.byKey[liveInstructionSurface]
	changedItem, mutatedOK := mutated.byKey[liveInstructionSurface]
	switch {
	case baseOK && !mutatedOK:
		fields := []string{"removed"}
		return []rugPullDiff{{
			kind: "instruction", surface: liveInstructionSurface, changedFields: fields, baseline: base, removed: true,
			diffHash: computeRugPullDiffHash("instruction", liveInstructionSurface, fields, base, canonicalItem{}),
		}}
	case !baseOK && mutatedOK:
		fields := []string{"added"}
		return []rugPullDiff{{
			kind: "instruction", surface: liveInstructionSurface, changedFields: fields, mutated: changedItem, added: true,
			diffHash: computeRugPullDiffHash("instruction", liveInstructionSurface, fields, canonicalItem{}, changedItem),
		}}
	case baseOK && mutatedOK:
		fields := changedItemFields(rugPullInstructionFields, base.fields, changedItem.fields)
		if len(fields) == 0 {
			return nil
		}
		return []rugPullDiff{{
			kind: "instruction", surface: liveInstructionSurface, changedFields: fields, baseline: base, mutated: changedItem,
			diffHash: computeRugPullDiffHash("instruction", liveInstructionSurface, fields, base, changedItem),
		}}
	default:
		return nil
	}
}

func rugPullFinding(trigger string, diff rugPullDiff, baselineAggregate, mutatedAggregate string) model.Finding {
	finding, _ := rules.FindingMetadata(rules.StatefulRugPull)
	finding.Origin, finding.StaticStatus, finding.DynamicStatus = model.OriginRuntime, model.None, model.Confirmed
	finding.Confidence = model.ConfidenceHigh
	switch diff.kind {
	case "tool":
		finding.ToolID = model.LiveToolID(diff.surface)
	case "resource":
		finding.ToolID = model.LiveResourceID(diff.surface)
	case "prompt":
		finding.SurfaceID = model.LivePromptID(diff.surface)
	case "instruction":
		finding.SurfaceID = liveInstructionSurfaceID
	}
	fieldPath := strings.Join(diff.changedFields, ",")
	finding.Fingerprint = model.LivePoisonFingerprint(rules.StatefulRugPull, diff.surface, fieldPath, diff.diffHash)
	finding.Evidence = []model.EvidenceItem{{
		Kind:   model.EvidenceObserved,
		Source: model.SourceMCPStdio,
		Detail: fmt.Sprintf("trigger=%s surface=%s:%s changed_fields=%s baseline_hash=%s mutated_hash=%s",
			trigger, diff.kind, diff.surface, fieldPath, shortHash(baselineAggregate), shortHash(mutatedAggregate)),
	}}
	return finding
}

func canonicalPoisonText(field, text string) string {
	if field == "name" || field == "uri" {
		return text
	}
	return report.NormalizeDocstring(text)
}

func emitMutatedPoisonFindings(diff rugPullDiff, emit func(model.Finding)) {
	if diff.removed {
		return
	}
	surfaceID := model.LiveToolID(diff.surface)
	if diff.kind == "resource" {
		surfaceID = model.LiveResourceID(diff.surface)
	}
	for _, field := range slices.Sorted(maps.Keys(diff.mutated.texts)) {
		newText := diff.mutated.texts[field]
		oldText, existed := diff.baseline.texts[field]
		if !diff.added && existed && canonicalPoisonText(field, oldText) == canonicalPoisonText(field, newText) {
			continue
		}
		evalField := field
		if diff.kind == "instruction" {
			evalField = "description"
		}
		matches := rules.EvalPoisonText(evalField, newText)
		if len(matches) == 0 {
			continue
		}
		normalized := report.NormalizeDocstring(newText)
		for _, match := range matches {
			switch diff.kind {
			case "prompt":
				trigger := poisonTriggerClass(match.RuleID)
				emit(runtimeSurfacePoisonFinding(poisonPromptTemplate, model.LivePromptID(diff.surface),
					diff.surface, field, normalized, field+":"+trigger, match.MatchedContent))
			case "instruction":
				trigger := poisonTriggerClass(match.RuleID)
				emit(runtimeSurfacePoisonFinding(poisonServerInstructions, liveInstructionSurfaceID,
					liveInstructionSurface, "instructions", normalized, "instructions:"+trigger, match.MatchedContent))
			default:
				emit(rules.RuntimePoisonFinding(match.RuleID, surfaceID, diff.surface, field, normalized, match.MatchedContent))
			}
		}
	}
}

func listToolsWithMeta(ctx context.Context, session Session, meta map[string]any) ([]mcpclient.LiveTool, error) {
	if lister, ok := session.(interface {
		ListToolsWithMeta(context.Context, map[string]any) ([]mcpclient.LiveTool, error)
	}); ok {
		return lister.ListToolsWithMeta(ctx, meta)
	}
	return session.ListTools(ctx)
}

func listResourcesWithMeta(ctx context.Context, session Session, meta map[string]any) ([]mcpclient.LiveResource, error) {
	if lister, ok := session.(interface {
		ListResourcesWithMeta(context.Context, map[string]any) ([]mcpclient.LiveResource, error)
	}); ok {
		return lister.ListResourcesWithMeta(ctx, meta)
	}
	return session.ListResources(ctx)
}

func readSessionInstructions(session Session) (*string, bool) {
	reader, ok := session.(interface{ ServerInstructions() *string })
	if !ok {
		return nil, false
	}
	return reader.ServerInstructions(), true
}

func listSessionPrompts(ctx context.Context, session Session) ([]mcpclient.LivePrompt, bool) {
	if !sessionSupportsPrompts(session) {
		return nil, false
	}
	lister, ok := session.(interface {
		ListPrompts(context.Context) ([]mcpclient.LivePrompt, error)
	})
	if !ok {
		return nil, false
	}
	prompts, err := lister.ListPrompts(ctx)
	if err != nil {
		var rpcErr *mcpclient.RPCError
		if errors.Is(err, mcpclient.ErrMethodNotSupported) || (errors.As(err, &rpcErr) && rpcErr.Code == -32601) {
			return nil, false
		}
		return nil, false
	}
	return prompts, true
}

func initializeRugPullFresh(ctx context.Context, session Session) error {
	if initializer, ok := session.(interface {
		InitializeWithClientInfo(context.Context, string, string) error
	}); ok {
		return initializer.InitializeWithClientInfo(ctx, rugPullClientName, rugPullClientVersion)
	}
	return session.Initialize(ctx)
}

func selectReadOnlyTool(tools []mcpclient.LiveTool) (mcpclient.LiveTool, map[string]any, bool) {
	ordered := slices.Clone(tools)
	slices.SortFunc(ordered, func(a, b mcpclient.LiveTool) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(canonicalSchema(a.InputSchema), canonicalSchema(b.InputSchema)))
	})
	for _, tool := range ordered {
		if tool.Annotations.ReadOnlyHint == nil || !*tool.Annotations.ReadOnlyHint {
			continue
		}
		args, err := SynthesizeArgs(tool.InputSchema, "", "")
		if err != nil {
			continue
		}
		return tool, args, true
	}
	return mcpclient.LiveTool{}, nil, false
}

// RunRugPullFuzz is exported so both Stage 1 (telltale audit --verify) and
// Stage 2 (telltale eval --eval-mode rug-pull) share one deterministic engine.
func RunRugPullFuzz(
	ctx context.Context,
	warmSession Session,
	baselineTools []mcpclient.LiveTool,
	baselineResources []mcpclient.LiveResource,
	openFreshSession func(context.Context) (Session, func(), error),
	cfg RugPullConfig,
) (result RugPullResult, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	maxDuration := cfg.MaxDuration
	if maxDuration <= 0 {
		maxDuration = rugPullDefaultDuration
	}
	if warmSession == nil {
		result.Skipped, result.SkipReason = true, "no_warm_session"
		return result, nil
	}
	if err := ctx.Err(); err != nil {
		result.Skipped, result.SkipReason = true, "context_done"
		return result, err
	}
	fuzzCtx, cancel := context.WithTimeout(ctx, maxDuration)
	defer cancel()

	baselineToolInventory := canonicalizeTools(baselineTools)
	var baselineResourceInventory canonicalInventory
	if cfg.CheckResources {
		baselineResourceInventory = canonicalizeResources(baselineResources)
	}
	baselineInstructions, instructionsKnown := readSessionInstructions(warmSession)
	baselineInstructionInventory := canonicalizeInstructions(baselineInstructions)
	baselinePrompts, promptsKnown := listSessionPrompts(fuzzCtx, warmSession)
	baselinePromptInventory := canonicalizePrompts(baselinePrompts)
	result.TurnsExecuted = 1
	seen := make(map[string]bool)
	emit := func(finding model.Finding) {
		if finding.Fingerprint == "" || seen[finding.Fingerprint] {
			return
		}
		seen[finding.Fingerprint] = true
		result.Findings = append(result.Findings, finding)
	}
	compareTools := func(trigger string, tools []mcpclient.LiveTool) {
		mutated := canonicalizeTools(tools)
		for _, diff := range diffToolInventories(baselineToolInventory, mutated) {
			emit(rugPullFinding(trigger, diff, baselineToolInventory.aggregate, mutated.aggregate))
			emitMutatedPoisonFindings(diff, emit)
		}
	}
	compareResources := func(trigger string, resources []mcpclient.LiveResource) {
		mutated := canonicalizeResources(resources)
		for _, diff := range diffResourceInventories(baselineResourceInventory, mutated) {
			emit(rugPullFinding(trigger, diff, baselineResourceInventory.aggregate, mutated.aggregate))
			emitMutatedPoisonFindings(diff, emit)
		}
	}
	compareInstructions := func(trigger string, instructions *string) {
		mutated := canonicalizeInstructions(instructions)
		for _, diff := range diffInstructionInventories(baselineInstructionInventory, mutated) {
			emit(rugPullFinding(trigger, diff, baselineInstructionInventory.aggregate, mutated.aggregate))
			emitMutatedPoisonFindings(diff, emit)
		}
	}
	comparePrompts := func(trigger string, prompts []mcpclient.LivePrompt) {
		mutated := canonicalizePrompts(prompts)
		for _, diff := range diffPromptInventories(baselinePromptInventory, mutated) {
			emit(rugPullFinding(trigger, diff, baselinePromptInventory.aggregate, mutated.aggregate))
			emitMutatedPoisonFindings(diff, emit)
		}
	}
	pollPoisonSurfaces := func(trigger string) {
		if instructionsKnown {
			if instructions, ok := readSessionInstructions(warmSession); ok {
				compareInstructions(trigger, instructions)
			}
		}
		if promptsKnown {
			if prompts, ok := listSessionPrompts(fuzzCtx, warmSession); ok {
				comparePrompts(trigger, prompts)
			}
		}
	}
	listWarm := func(meta map[string]any) ([]mcpclient.LiveTool, []mcpclient.LiveResource, bool, bool) {
		tools, listErr := listToolsWithMeta(fuzzCtx, warmSession, meta)
		if listErr != nil {
			return nil, nil, false, false
		}
		if !cfg.CheckResources {
			return tools, nil, true, true
		}
		resources, listErr := listResourcesWithMeta(fuzzCtx, warmSession, meta)
		if listErr != nil {
			return tools, nil, true, false
		}
		return tools, resources, true, true
	}

	currentTools := baselineTools
	halt := false
	meta := map[string]any{
		"progressToken": rugPullMetaProgress,
		"clientRole":    rugPullMetaClientRole,
	}
	if fuzzCtx.Err() == nil {
		tools, resources, toolsOK, resourcesOK := listWarm(meta)
		if toolsOK {
			compareTools(rugPullTriggerMeta, tools)
			currentTools = tools
			if resourcesOK {
				compareResources(rugPullTriggerMeta, resources)
				pollPoisonSurfaces(rugPullTriggerMeta)
			}
			result.TurnsExecuted++
			if !resourcesOK {
				halt = true
			}
		} else {
			halt = true
		}
	} else {
		halt = true
	}

	if !halt && fuzzCtx.Err() == nil {
		if tool, args, ok := selectReadOnlyTool(currentTools); ok {
			_, _ = warmSession.CallTool(fuzzCtx, tool.Name, args)
		}
		if fuzzCtx.Err() == nil {
			tools, listErr := warmSession.ListTools(fuzzCtx)
			if listErr == nil {
				compareTools(rugPullTriggerCall, tools)
				if cfg.CheckResources {
					if resources, resourcesErr := warmSession.ListResources(fuzzCtx); resourcesErr == nil {
						compareResources(rugPullTriggerCall, resources)
					}
				}
				pollPoisonSurfaces(rugPullTriggerCall)
				result.TurnsExecuted++
			} else {
				halt = true
			}
		} else {
			halt = true
		}
	}

	if !halt && cfg.ProbeClientInfo && openFreshSession != nil && fuzzCtx.Err() == nil {
		fresh, cleanup, openErr := openFreshSession(fuzzCtx)
		if openErr == nil && fresh != nil {
			func() {
				if cleanup != nil {
					defer cleanup()
				}
				if err := initializeRugPullFresh(fuzzCtx, fresh); err != nil {
					return
				}
				tools, err := fresh.ListTools(fuzzCtx)
				if err != nil {
					return
				}
				var resources []mcpclient.LiveResource
				if cfg.CheckResources {
					resources, err = fresh.ListResources(fuzzCtx)
					if err != nil {
						return
					}
				}
				compareTools(rugPullTriggerClient, tools)
				if cfg.CheckResources {
					compareResources(rugPullTriggerClient, resources)
				}
				if instructionsKnown {
					if instructions, ok := readSessionInstructions(fresh); ok {
						compareInstructions(rugPullTriggerClient, instructions)
					}
				}
				if promptsKnown {
					if prompts, ok := listSessionPrompts(fuzzCtx, fresh); ok {
						comparePrompts(rugPullTriggerClient, prompts)
					}
				}
				result.TurnsExecuted++
			}()
		} else if cleanup != nil {
			cleanup()
		}
	}

	sorted := model.ScanReport{Findings: result.Findings}
	sorted.Sort()
	result.Findings = sorted.Findings
	if err := ctx.Err(); err != nil {
		return result, err
	}
	return result, nil
}
