package verify

import (
	"context"
	"encoding/json"
	"maps"
	"slices"

	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/report"
	"github.com/Timatoot/telltale/internal/rules"
)

// InventoryReconciler joins one complete tools/list response to the static report.
type InventoryReconciler struct{}

// Resource joins use exact advertised URI/template text. Duplicate static
// registrations or live matches cannot identify a unique handler to exercise.
func reconcileResource(static []model.ResourceFact, surfaceID string, loc *model.Location, live []mcpclient.LiveResource, templates []mcpclient.LiveResourceTemplate) (string, model.DynamicReason) {
	var candidates []model.ResourceFact
	for _, resource := range static {
		if resource.ResourceID == surfaceID {
			candidates = append(candidates, resource)
		}
	}
	if len(candidates) > 1 && loc != nil {
		candidates = slices.DeleteFunc(candidates, func(r model.ResourceFact) bool {
			return r.SourceLocation == nil || !locationContains(*r.SourceLocation, *loc)
		})
		if len(candidates) != 1 {
			return "", model.AmbiguousJoin
		}
	}
	if len(candidates) > 1 {
		return "", model.AmbiguousJoin
	}
	if len(candidates) == 0 || candidates[0].URITemplate == "" {
		return "", model.ResourceNotLive
	}
	uri := candidates[0].URITemplate
	count := 0
	for _, resource := range static {
		if resource.URITemplate == uri {
			count++
		}
	}
	matched, found, ambiguous := matchLiveResource(uri, live, templates)
	if count > 1 || ambiguous {
		return "", model.AmbiguousJoin
	}
	if !found {
		return "", model.ResourceNotLive
	}
	return matched, ""
}

// Reconcile publishes the inventory, coverage and finding updates together.
// The caller applies policy after the remaining verification outcomes are known.
func (InventoryReconciler) Reconcile(ctx context.Context, scan *model.ScanReport, live []mcpclient.LiveTool) error {
	next := *scan
	next.Inventory = slices.Clone(scan.Inventory)
	next.Findings = slices.Clone(scan.Findings)
	next.Coverage.UnresolvedDescriptions = slices.Clone(scan.Coverage.UnresolvedDescriptions)
	next.Coverage.RuntimeCoverage = &model.RuntimeCoverage{}
	registrations := make(map[string][]int)
	var unresolvedTools []int
	for i, t := range scan.Inventory {
		if t.Name != "" {
			registrations[t.Name] = append(registrations[t.Name], i)
		} else if t.SourceLocation != nil {
			unresolvedTools = append(unresolvedTools, i)
		}
	}
	// The source span disambiguates static IDs containing a literal '#' or ':'.
	type registration struct {
		id       string
		location model.Location
	}
	findings := make(map[registration][]int)
	for i, f := range scan.Findings {
		if f.Origin == model.OriginStatic && f.Family == model.FamilyPoisoning && f.DynamicStatus == model.NotRun && f.Location != nil {
			key := registration{f.ToolID, *f.Location}
			findings[key] = append(findings[key], i)
		}
	}
	recordOutcome := func(tool model.ToolFact, observed *liveMetadata, reason model.DynamicReason) map[poisonKey]bool {
		if tool.SourceLocation == nil {
			return nil
		}
		var confirmed map[poisonKey]bool
		for _, i := range findings[registration{tool.ToolID, *tool.MetadataLocation()}] {
			f := &next.Findings[i]
			switch reason {
			case model.ToolNotLive:
				f.DynamicStatus, f.DynamicReason = model.Skipped, new(reason)
			case model.AmbiguousJoin:
				f.DynamicStatus, f.DynamicReason = model.Inconclusive, new(reason)
			default:
				if key, ok := observed.updateStatic(f); ok {
					if confirmed == nil {
						confirmed = make(map[poisonKey]bool)
					}
					confirmed[key] = true
				}
			}
		}
		return confirmed
	}
	seen := make(map[string]bool)
	for _, peer := range live {
		if err := ctx.Err(); err != nil {
			return err
		}
		if peer.Name == "" || seen[peer.Name] {
			return mcpclient.ErrProtocolViolation
		}
		seen[peer.Name] = true
		m, err := readLiveMetadata(peer)
		if err != nil {
			return err
		}
		if err := m.scanText(ctx); err != nil {
			return err
		}
		indices := registrations[peer.Name]
		var confirmed map[poisonKey]bool
		if len(indices) == 1 {
			tool := &next.Inventory[indices[0]]
			m.fact.ToolID = tool.ToolID
			tool.LiveDescription = peer.Description
			next.Findings = append(next.Findings, m.drift(*tool)...)
			confirmed = recordOutcome(next.Inventory[indices[0]], m, "")
		} else {
			// An ambiguous live observation has no unique static identity.
			next.Inventory = append(next.Inventory, m.fact)
			if len(indices) == 0 {
				next.Coverage.RuntimeOnlyTools = append(next.Coverage.RuntimeOnlyTools, peer.Name)
			}
		}
		for field := range m.unresolved {
			next.Coverage.UnresolvedDescriptions = append(next.Coverage.UnresolvedDescriptions, model.UnresolvedDescription{ToolID: m.fact.ToolID, Field: field})
		}
		next.Findings = append(next.Findings, m.runtimeTextFindings(confirmed)...)
	}
	for name, indices := range registrations {
		if !seen[name] {
			next.Coverage.StaticOnlyTools = append(next.Coverage.StaticOnlyTools, name)
		}
		var reason model.DynamicReason
		switch {
		case len(indices) > 1:
			next.Coverage.AmbiguousJoins = append(next.Coverage.AmbiguousJoins, name)
			reason = model.AmbiguousJoin
		case !seen[name]:
			reason = model.ToolNotLive
		default:
			continue
		}
		for _, i := range indices {
			recordOutcome(next.Inventory[i], nil, reason)
		}
	}
	for _, i := range unresolvedTools {
		recordOutcome(next.Inventory[i], nil, model.ToolNotLive)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	next.Coverage.ToolsDiscovered = len(next.Inventory)
	next.Sort()
	next.Coverage.UnresolvedDescriptions = slices.Compact(next.Coverage.UnresolvedDescriptions)
	*scan = next
	return nil
}

type liveMetadata struct {
	fact model.ToolFact
	// Key by field as well as rule and matched content. A directive that
	// moved between parameters cannot confirm the original static finding.
	fields       map[string]string
	matches      map[string][]rules.TextMatch
	unresolved   map[string]bool
	schemaOpaque bool
}

func paramField(name string) string { return "param:" + name + ".description" }

func readLiveMetadata(peer mcpclient.LiveTool) (*liveMetadata, error) {
	m := &liveMetadata{
		fact: model.ToolFact{ToolID: model.LiveToolID(peer.Name), Name: peer.Name, LiveDescription: peer.Description,
			Annotations: model.Annotations{
				Title:           peer.Annotations.Title,
				ReadOnlyHint:    peer.Annotations.ReadOnlyHint,
				DestructiveHint: peer.Annotations.DestructiveHint,
				OpenWorldHint:   peer.Annotations.OpenWorldHint,
			}},
		fields: map[string]string{"name": peer.Name}, matches: make(map[string][]rules.TextMatch), unresolved: make(map[string]bool),
	}
	if peer.Title != nil {
		m.fields["title"] = *peer.Title
	}
	if peer.Annotations.Title != nil {
		m.fields["annotation:title"] = *peer.Annotations.Title
	}
	if peer.Description != nil {
		m.fields["description"] = *peer.Description
	}
	var doc map[string]any
	if len(peer.InputSchema) > maxSchemaBytes || json.Unmarshal(peer.InputSchema, &doc) != nil || doc == nil {
		return nil, mcpclient.ErrProtocolViolation
	}
	remaining := maxSchemaBytes
	resolvedRoot, ok := derefSchemaMap(doc, doc, &remaining)
	if !ok {
		m.schemaOpaque = true
		return m, nil
	}
	if _, hasProps := resolvedRoot["properties"]; !hasProps {
		for _, kw := range []string{"anyOf", "oneOf", "allOf"} {
			if _, exists := resolvedRoot[kw]; exists {
				m.schemaOpaque = true
				return m, nil
			}
		}
		return m, nil
	}
	properties, ok := resolvedRoot["properties"].(map[string]any)
	if !ok || properties == nil {
		return nil, mcpclient.ErrProtocolViolation
	}
	for _, name := range slices.Sorted(maps.Keys(properties)) {
		rawProp := properties[name]
		p := model.Parameter{Name: name}
		// Boolean schemas and union types still declare a parameter name.
		if _, isBool := rawProp.(bool); !isBool {
			prop, ok := rawProp.(map[string]any)
			if !ok || prop == nil {
				return nil, mcpclient.ErrProtocolViolation
			}
			if rawDesc, exists := prop["description"]; exists {
				desc, ok := rawDesc.(string)
				if !ok {
					return nil, mcpclient.ErrProtocolViolation
				}
				p.Description = &desc
				p.DescriptionResolved = true
				m.fields[paramField(name)] = desc
			} else if target, resolved := derefSchemaMap(doc, prop, &remaining); resolved {
				if rawDesc, exists := target["description"]; exists {
					desc, ok := rawDesc.(string)
					if !ok {
						return nil, mcpclient.ErrProtocolViolation
					}
					p.Description = &desc
					p.DescriptionResolved = true
					m.fields[paramField(name)] = desc
				}
				if rawType, ok := target["type"].(string); ok {
					p.DeclaredType = rawType
				}
			} else {
				m.unresolved[paramField(name)] = true
			}
			if p.DeclaredType == "" {
				if rawType, ok := prop["type"].(string); ok {
					p.DeclaredType = rawType
				}
			}
		}
		m.fact.Parameters = append(m.fact.Parameters, p)
	}
	return m, nil
}

// derefSchemaMap follows a bounded chain of document-local $ref pointers to a
// schema object, returning false on cycles, external/unresolved refs, or budget exhaustion.
func derefSchemaMap(doc, node map[string]any, remaining *int) (map[string]any, bool) {
	active := make(map[string]bool)
	cur := node
	for depth := 0; depth < maxSchemaDepth; depth++ {
		rawRef, hasRef := cur["$ref"]
		if !hasRef {
			return cur, true
		}
		ref, ok := rawRef.(string)
		if !ok || *remaining <= 0 {
			return nil, false
		}
		pointer, target, ok := resolveLocalRef(doc, ref)
		if !ok || active[pointer] {
			return nil, false
		}
		encoded, err := json.Marshal(target)
		if err != nil {
			return nil, false
		}
		*remaining -= len(encoded)
		if *remaining < 0 {
			return nil, false
		}
		next, ok := target.(map[string]any)
		if !ok || next == nil {
			return nil, false
		}
		active[pointer] = true
		cur = next
	}
	_, hasRef := cur["$ref"]
	return cur, !hasRef
}

type poisonKey struct{ field, ruleID, content string }

func (m *liveMetadata) runtimeFinding(id, field, normalized, excerpt string) model.Finding {
	f, _ := rules.FindingMetadata(id) // Only EvalPoisonText IDs and RuntimeDrift reach this path.
	f.Origin, f.StaticStatus, f.DynamicStatus = model.OriginRuntime, model.None, model.Confirmed
	f.ToolID, f.Confidence = m.fact.ToolID, model.ConfidenceHigh
	f.Fingerprint = model.LivePoisonFingerprint(id, m.fact.Name, field, normalized)
	f.Evidence = []model.EvidenceItem{{Kind: model.EvidenceObserved, Source: model.SourceMCPStdio, Detail: field,
		RedactedExcerpt: excerpt}}
	return f
}

func (m *liveMetadata) scanText(ctx context.Context) error {
	for field, raw := range m.fields {
		if err := ctx.Err(); err != nil {
			return err
		}
		if matches := rules.EvalPoisonText(field, raw); len(matches) > 0 {
			m.matches[field] = matches
		}
	}
	return nil
}

func (m *liveMetadata) runtimeTextFindings(confirmed map[poisonKey]bool) []model.Finding {
	var found []model.Finding
	for field, matches := range m.matches {
		normalized := report.NormalizeDocstring(m.fields[field])
		for _, match := range matches {
			if confirmed[poisonKey{field, match.RuleID, match.MatchedContent}] {
				continue
			}
			found = append(found, m.runtimeFinding(match.RuleID, field, normalized, match.MatchedContent))
		}
	}
	return found
}

func (m *liveMetadata) drift(t model.ToolFact) []model.Finding {
	var found []model.Finding
	compare := func(field string, resolved bool, declaration *string) {
		if !resolved || m.unresolved[field] {
			m.unresolved[field] = true
			return
		}
		declared := ""
		if declaration != nil {
			declared = report.NormalizeDocstring(*declaration)
		}
		normalized := report.NormalizeDocstring(m.fields[field])
		if declared != normalized {
			found = append(found, m.runtimeFinding(rules.RuntimeDrift, field, normalized, normalized))
		}
	}
	compare("description", t.DescriptionResolved, t.DeclaredDescription)
	compare("title", !t.TitleOpaque, t.DeclaredTitle)
	compare("annotation:title", !t.AnnotationTitleOpaque, t.Annotations.Title)
	liveNames := make(map[string]bool, len(m.fact.Parameters))
	for _, p := range m.fact.Parameters {
		liveNames[p.Name] = true
	}
	staticNames := make(map[string]bool, len(t.Parameters))
	for _, p := range t.Parameters {
		staticNames[p.Name] = true
		if liveNames[p.Name] {
			compare(paramField(p.Name), p.DescriptionResolved, p.Description)
		} else if m.schemaOpaque || !p.DescriptionResolved {
			m.unresolved[paramField(p.Name)] = true
		}
	}
	if !t.ParametersIncomplete && !m.schemaOpaque && !maps.Equal(staticNames, liveNames) {
		// JSON delimits names unambiguously, even for commas and control bytes.
		sortedNames := slices.AppendSeq(make([]string, 0, len(liveNames)), maps.Keys(liveNames))
		slices.Sort(sortedNames)
		names, _ := json.Marshal(sortedNames)
		found = append(found, m.runtimeFinding(rules.RuntimeDrift, "parameters", string(names), string(names)))
	}
	return found
}

func (m *liveMetadata) updateStatic(f *model.Finding) (poisonKey, bool) {
	for _, item := range f.Evidence {
		if item.Kind != model.EvidenceDeclared || item.Source != model.SourceTreeSitter || m.unresolved[item.Detail] {
			continue
		}
		for _, match := range m.matches[item.Detail] {
			if match.RuleID == f.ID && match.MatchedContent == item.RedactedExcerpt {
				f.DynamicStatus, f.DynamicReason = model.Confirmed, nil
				observed := item
				observed.Kind, observed.Source = model.EvidenceObserved, model.SourceMCPStdio
				f.Evidence = slices.Concat(f.Evidence, []model.EvidenceItem{observed})
				return poisonKey{item.Detail, match.RuleID, match.MatchedContent}, true
			}
		}
		f.DynamicStatus, f.DynamicReason = model.NotReproduced, nil
		return poisonKey{}, false
	}
	f.DynamicStatus, f.DynamicReason = model.Inconclusive, new(model.DescriptionUnresolved)
	return poisonKey{}, false
}
