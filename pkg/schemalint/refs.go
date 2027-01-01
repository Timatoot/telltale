package schemalint

import (
	"sort"
	"strconv"
	"strings"

	"github.com/Timatoot/telltale/pkg/linttypes"
)

type schemaRefEdge struct {
	source    string
	target    string
	fieldPath string
	raw       string
	isRef     bool
}

type schemaRefOccurrence struct {
	ref       string
	fieldPath string
	source    string
}

// lintSchemaRefs enforces local-only $ref/$dynamicRef values, resolves RFC
// 6901 local JSON Pointers, reports missing targets, and detects $ref cycles
// with a three-color depth-first search. All traversal is bounded and works
// on already-decoded JSON without panicking on malformed pointers.
func lintSchemaRefs(surface string, root map[string]any, opts Options) []linttypes.Finding {
	findings := lintSchemaIDs(surface, root, opts)
	occurrences := collectSchemaRefOccurrences(root, nil, 0, opts.MaxDepth+8)
	if len(occurrences) == 0 {
		return findings
	}
	anchors := collectSchemaAnchors(root, nil, 0, opts.MaxDepth+8)

	adjacency := make(map[string][]schemaRefEdge)
	nodes := make(map[string]bool)
	nodes[""] = true
	collectContainmentEdges(root, nil, adjacency, nodes, 0, opts.MaxDepth+8)
	for _, occ := range occurrences {
		excerpt := excerptBytes(occ.ref, 160)
		if !strings.HasPrefix(occ.ref, "#") {
			findings = append(findings, remoteRefFinding(surface, occ.fieldPath,
				"remote reference \""+excerptBytes(occ.ref, 120)+"\" is not a local JSON Pointer", excerpt))
			continue
		}
		target, canonical, ok, malformed := resolveLocalReference(root, occ.ref, anchors)
		if malformed {
			findings = append(findings, hygieneFinding(surface, occ.fieldPath,
				"malformed local JSON Pointer reference \""+excerptBytes(occ.ref, 120)+"\"", excerpt))
			continue
		}
		if !ok {
			findings = append(findings, hygieneFinding(surface, occ.fieldPath,
				"unresolved local JSON Pointer reference \""+excerptBytes(occ.ref, 120)+"\"", excerpt))
			continue
		}
		_ = target
		edge := schemaRefEdge{source: occ.source, target: canonical, fieldPath: occ.fieldPath, raw: occ.ref, isRef: true}
		adjacency[edge.source] = append(adjacency[edge.source], edge)
		nodes[edge.source] = true
		nodes[edge.target] = true
	}

	orderedNodes := make([]string, 0, len(nodes))
	for node := range nodes {
		orderedNodes = append(orderedNodes, node)
	}
	sort.Strings(orderedNodes)
	for source := range adjacency {
		sort.SliceStable(adjacency[source], func(i, j int) bool {
			a, b := adjacency[source][i], adjacency[source][j]
			return a.fieldPath < b.fieldPath || (a.fieldPath == b.fieldPath && a.target < b.target)
		})
	}

	color := make(map[string]uint8, len(nodes))
	reported := make(map[string]bool)
	var visit func(string)
	visit = func(node string) {
		color[node] = 1
		for _, edge := range adjacency[node] {
			if !edge.isRef && color[edge.target] == 1 {
				continue
			}
			switch color[edge.target] {
			case 1:
				key := edge.source + "\x00" + edge.target
				if reported[key] {
					continue
				}
				reported[key] = true
				findings = append(findings, linttypes.Finding{
					RuleID:         RuleDOSLimit,
					CheckID:        checkSchemaRefs,
					Severity:       linttypes.SeverityMedium,
					Deterministic:  true,
					Title:          "JSON Schema resource limit exceeded",
					Summary:        "A tool inputSchema exceeds schema size, nesting depth, composition, or subschema limits or contains a cyclic local reference.",
					Remediation:    "Reduce JSON Schema size, nesting depth, composition branches, or subschema count and remove cyclic $ref chains.",
					Surface:        surface,
					FieldPath:      edge.fieldPath,
					Detail:         "cyclic $ref detected",
					Excerpt:        excerptBytes(edge.raw, 160),
					CWE:            []string{"CWE-674", "CWE-400"},
					OWASP:          []string{"MCP05"},
					SpecRefs:       []string{"SEP-2106"},
					NormativeLevel: "MUST",
				})
			case 0:
				visit(edge.target)
			}
		}
		color[node] = 2
	}
	for _, node := range orderedNodes {
		if color[node] == 0 {
			visit(node)
		}
	}
	return findings
}

// lintSchemaIDs walks $id declarations at any schema depth and flags any
// non-fragment identifier that changes the schema's base URI. $schema is a
// dialect identifier and is intentionally never inspected.
func lintSchemaIDs(surface string, root map[string]any, opts Options) []linttypes.Finding {
	var findings []linttypes.Finding
	var walk func(value any, path []string, depth int)
	walk = func(value any, path []string, depth int) {
		if depth > opts.MaxDepth+8 {
			return
		}
		switch node := value.(type) {
		case map[string]any:
			for _, key := range sortedMapKeys(node) {
				if key == "$schema" {
					continue
				}
				childPath := appendPath(path, key)
				if key == "$id" {
					if id, ok := node[key].(string); ok {
						if altersSchemaBaseURI(id) {
							findings = append(findings, remoteRefFinding(surface, jsonPointer(childPath),
								"remote $id URI \""+excerptBytes(id, 120)+"\" alters base-URI resolution", excerptBytes(id, 160)))
						}
						continue
					}
				}
				walk(node[key], childPath, depth+1)
			}
		case []any:
			for i, child := range node {
				walk(child, appendPath(path, strconv.Itoa(i)), depth+1)
			}
		}
	}
	walk(root, nil, 0)
	return findings
}

func altersSchemaBaseURI(id string) bool {
	return strings.TrimSpace(id) != "" && !strings.HasPrefix(id, "#")
}

func collectContainmentEdges(value any, path []string, adjacency map[string][]schemaRefEdge, nodes map[string]bool, depth, maxDepth int) {
	if depth > maxDepth {
		return
	}
	source := jsonPointer(path)
	type childNode struct {
		path  []string
		value any
	}
	var children []childNode
	switch node := value.(type) {
	case map[string]any:
		for _, key := range sortedMapKeys(node) {
			child := node[key]
			switch child.(type) {
			case map[string]any, []any:
				children = append(children, childNode{path: appendPath(path, key), value: child})
			}
		}
	case []any:
		for i, child := range node {
			switch child.(type) {
			case map[string]any, []any:
				children = append(children, childNode{path: appendPath(path, strconv.Itoa(i)), value: child})
			}
		}
	}
	for _, child := range children {
		target := jsonPointer(child.path)
		nodes[target] = true
		adjacency[source] = append(adjacency[source], schemaRefEdge{
			source:    source,
			target:    target,
			fieldPath: target,
		})
		collectContainmentEdges(child.value, child.path, adjacency, nodes, depth+1, maxDepth)
	}
}

func collectSchemaRefOccurrences(value any, path []string, depth, maxDepth int) []schemaRefOccurrence {
	if depth > maxDepth {
		return nil
	}
	var occurrences []schemaRefOccurrence
	switch node := value.(type) {
	case map[string]any:
		source := jsonPointer(path)
		for _, key := range []string{"$ref", "$dynamicRef"} {
			if raw, ok := node[key]; ok {
				if ref, ok := raw.(string); ok {
					occurrences = append(occurrences, schemaRefOccurrence{
						ref:       ref,
						fieldPath: jsonPointer(appendPath(path, key)),
						source:    source,
					})
				}
			}
		}
		for _, key := range sortedMapKeys(node) {
			if key == "$ref" || key == "$dynamicRef" {
				continue
			}
			occurrences = append(occurrences, collectSchemaRefOccurrences(node[key], appendPath(path, key), depth+1, maxDepth)...)
		}
	case []any:
		for i, child := range node {
			occurrences = append(occurrences, collectSchemaRefOccurrences(child, appendPath(path, strconv.Itoa(i)), depth+1, maxDepth)...)
		}
	}
	return occurrences
}

type schemaAnchor struct {
	value any
	path  string
}

func collectSchemaAnchors(value any, path []string, depth, maxDepth int) map[string]schemaAnchor {
	anchors := make(map[string]schemaAnchor)
	if depth > maxDepth {
		return anchors
	}
	var walk func(any, []string, int)
	walk = func(value any, path []string, depth int) {
		if depth > maxDepth {
			return
		}
		switch node := value.(type) {
		case map[string]any:
			for _, key := range []string{"$anchor", "$dynamicAnchor"} {
				if raw, ok := node[key]; ok {
					if name, ok := raw.(string); ok && name != "" {
						if _, exists := anchors[name]; !exists {
							anchors[name] = schemaAnchor{value: node, path: jsonPointer(path)}
						}
					}
				}
			}
			for _, key := range sortedMapKeys(node) {
				walk(node[key], appendPath(path, key), depth+1)
			}
		case []any:
			for i, child := range node {
				walk(child, appendPath(path, strconv.Itoa(i)), depth+1)
			}
		}
	}
	walk(value, path, depth)
	return anchors
}

func resolveLocalReference(root any, ref string, anchors map[string]schemaAnchor) (target any, canonical string, ok, malformed bool) {
	if ref == "#" {
		return root, "", true, false
	}
	if !strings.HasPrefix(ref, "#/") {
		name := strings.TrimPrefix(ref, "#")
		if anchor, exists := anchors[name]; exists {
			return anchor.value, anchor.path, true, false
		}
		return nil, "", false, false
	}
	fragment := strings.TrimPrefix(ref, "#/")
	rawSegments := strings.Split(fragment, "/")
	segments := make([]string, len(rawSegments))
	for i, raw := range rawSegments {
		segment, valid := unescapeJSONPointerSegment(raw)
		if !valid {
			return nil, "", false, true
		}
		segments[i] = segment
	}
	current := root
	for _, segment := range segments {
		switch node := current.(type) {
		case map[string]any:
			next, exists := node[segment]
			if !exists {
				return nil, "", false, false
			}
			current = next
		case []any:
			index, valid := parsePointerArrayIndex(segment)
			if !valid || index >= len(node) {
				return nil, "", false, false
			}
			current = node[index]
		default:
			return nil, "", false, false
		}
	}
	return current, jsonPointer(segments), true, false
}

func unescapeJSONPointerSegment(segment string) (string, bool) {
	if !strings.ContainsRune(segment, '~') {
		return segment, true
	}
	var out strings.Builder
	for i := 0; i < len(segment); i++ {
		if segment[i] != '~' {
			out.WriteByte(segment[i])
			continue
		}
		if i+1 >= len(segment) {
			return "", false
		}
		switch segment[i+1] {
		case '0':
			out.WriteByte('~')
		case '1':
			out.WriteByte('/')
		default:
			return "", false
		}
		i++
	}
	return out.String(), true
}

func parsePointerArrayIndex(segment string) (int, bool) {
	if segment == "" || (len(segment) > 1 && segment[0] == '0') {
		return 0, false
	}
	for _, r := range segment {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	index, err := strconv.Atoi(segment)
	if err != nil || index < 0 {
		return 0, false
	}
	return index, true
}
