package typescript

import (
	"path"
	"slices"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
)

type manifestNodeRef struct {
	data   *manifestData
	declID uintptr
}

type manifestData struct {
	path      string
	tools     []model.ToolFact
	resources []model.ResourceFact
}

func cloneLocation(loc *model.Location) *model.Location {
	if loc == nil {
		return nil
	}
	copy := *loc
	return &copy
}

func manifestCandidatePaths(srcRel, ref string, includeRoot bool) []string {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.ContainsAny(ref, "\x00\\") || strings.HasPrefix(ref, "/") || strings.Contains(ref, "://") {
		return nil
	}
	if !strings.HasSuffix(strings.ToLower(ref), ".json") {
		return nil
	}
	var out []string
	add := func(candidate string) {
		cleaned := path.Clean(candidate)
		if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
			return
		}
		if !strings.HasSuffix(strings.ToLower(cleaned), ".json") || slices.Contains(out, cleaned) {
			return
		}
		out = append(out, cleaned)
	}
	dir := path.Dir(srcRel)
	if dir == "." {
		dir = ""
	}
	add(path.Join(dir, ref))
	if includeRoot {
		add(ref)
	}
	return out
}

func lookupManifest(manifests map[string][]byte, srcRel, ref string, includeRoot bool) (*manifestData, bool) {
	if len(manifests) == 0 {
		return nil, false
	}
	for _, candidate := range manifestCandidatePaths(srcRel, ref, includeRoot) {
		raw, ok := manifests[candidate]
		if !ok {
			continue
		}
		tools, resources, ok := facts.ParseToolManifestJSON(raw, candidate)
		if !ok {
			continue
		}
		return &manifestData{path: candidate, tools: tools, resources: resources}, true
	}
	return nil, false
}

func unwrapAwait(n *sitter.Node) *sitter.Node {
	for depth := 0; depth < maxDepth && n != nil; depth++ {
		n = unwrapExpr(n)
		if kind(n) == "await_expression" {
			n = first(n)
			continue
		}
		return n
	}
	return n
}

func (f *sourceFile) parseReadCallPath(n *sitter.Node) (ref string, includeRoot bool, ok bool) {
	n = unwrapAwait(n)
	if kind(n) != "call_expression" {
		return "", false, false
	}
	fn := unwrapExpr(n.ChildByFieldName("function"))
	readCall := false
	switch kind(fn) {
	case "identifier":
		name := f.text(fn)
		readCall = name == "readFileSync" || name == "readFile"
	case "member_expression":
		name := f.text(fn.ChildByFieldName("property"))
		readCall = name == "readFileSync" || name == "readFile"
	}
	if !readCall {
		return "", false, false
	}
	args := n.ChildByFieldName("arguments")
	var arg *sitter.Node
	count := 0
	for child := range children(args) {
		count++
		if count > 2 {
			return "", false, false
		}
		if arg == nil {
			arg = child
		}
	}
	if arg == nil {
		return "", false, false
	}
	return f.parseManifestPathExpr(arg)
}

func (f *sourceFile) parseManifestPathExpr(n *sitter.Node) (ref string, includeRoot bool, ok bool) {
	n = unwrapAwait(n)
	if n == nil {
		return "", false, false
	}
	switch kind(n) {
	case "string", "template_string":
		lit := f.literal(n)
		if lit == nil || !strings.HasSuffix(strings.ToLower(*lit), ".json") {
			return "", false, false
		}
		rel := *lit
		include := !strings.HasPrefix(rel, "./") && !strings.HasPrefix(rel, "../")
		return rel, include, true
	case "new_expression":
		ctor := unwrapExpr(n.ChildByFieldName("constructor"))
		if kind(ctor) != "identifier" || f.text(ctor) != "URL" {
			return "", false, false
		}
		var args []*sitter.Node
		for child := range children(n.ChildByFieldName("arguments")) {
			args = append(args, child)
			if len(args) > 2 {
				return "", false, false
			}
		}
		if len(args) < 1 {
			return "", false, false
		}
		if args[0].Kind() != "string" && args[0].Kind() != "template_string" {
			return "", false, false
		}
		lit := f.literal(args[0])
		if lit == nil || !strings.HasSuffix(strings.ToLower(*lit), ".json") {
			return "", false, false
		}
		return *lit, false, true
	case "call_expression":
		fn := unwrapExpr(n.ChildByFieldName("function"))
		name := ""
		switch kind(fn) {
		case "identifier":
			name = f.text(fn)
		case "member_expression":
			name = f.text(fn.ChildByFieldName("property"))
		default:
			return "", false, false
		}
		if name != "join" && name != "resolve" {
			return "", false, false
		}
		var parts []string
		sawDirname := false
		for arg := range children(n.ChildByFieldName("arguments")) {
			u := unwrapAwait(arg)
			switch kind(u) {
			case "string", "template_string":
				lit := f.literal(u)
				if lit == nil {
					return "", false, false
				}
				parts = append(parts, *lit)
			case "identifier":
				if f.text(u) != "__dirname" {
					return "", false, false
				}
				sawDirname = true
			case "member_expression":
				obj := unwrapExpr(u.ChildByFieldName("object"))
				prop := f.text(u.ChildByFieldName("property"))
				if (kind(obj) == "meta_property" || f.text(obj) == "import.meta") && (prop == "dirname" || prop == "url") {
					sawDirname = true
				} else {
					return "", false, false
				}
			default:
				// Unsupported dynamic path segment: fail closed.
				return "", false, false
			}
		}
		if len(parts) == 0 {
			return "", false, false
		}
		joined := path.Join(parts...)
		if !strings.HasSuffix(strings.ToLower(joined), ".json") {
			return "", false, false
		}
		return joined, !sawDirname, true
	}
	return "", false, false
}

func (f *sourceFile) parseManifestLoader(n *sitter.Node) (*manifestData, bool) {
	if n == nil || len(f.manifests) == 0 || f.remaining < 0 {
		return nil, false
	}
	n = unwrapAwait(n)
	if kind(n) != "call_expression" {
		return nil, false
	}
	fn := unwrapExpr(n.ChildByFieldName("function"))
	if kind(fn) == "identifier" && f.text(fn) == "require" {
		arg := first(n.ChildByFieldName("arguments"))
		if arg == nil || (arg.Kind() != "string" && arg.Kind() != "template_string") {
			return nil, false
		}
		lit := f.literal(arg)
		if lit == nil {
			return nil, false
		}
		include := !strings.HasPrefix(*lit, "./") && !strings.HasPrefix(*lit, "../")
		return lookupManifest(f.manifests, f.path, *lit, include)
	}
	if kind(fn) != "member_expression" || f.text(fn.ChildByFieldName("property")) != "parse" {
		return nil, false
	}
	obj := unwrapExpr(fn.ChildByFieldName("object"))
	if kind(obj) != "identifier" || f.text(obj) != "JSON" {
		return nil, false
	}
	arg := first(n.ChildByFieldName("arguments"))
	if arg == nil {
		return nil, false
	}
	ref, include, ok := f.parseReadCallPath(arg)
	if !ok {
		return nil, false
	}
	return lookupManifest(f.manifests, f.path, ref, include)
}

func (f *sourceFile) manifestNodeData(n *sitter.Node) *manifestData {
	n = unwrapExpr(n)
	if n == nil {
		return nil
	}
	if ref, ok := f.nodeManifests[n.Id()]; ok && !f.mutatedManifests[ref.declID] {
		return ref.data
	}
	if ref, ok := f.exprManifests[n.Id()]; ok && !f.mutatedManifests[ref.declID] {
		return ref.data
	}
	if resolved := f.constantValue(n); resolved != nil {
		if ref, ok := f.nodeManifests[resolved.Id()]; ok && !f.mutatedManifests[ref.declID] {
			return ref.data
		}
		if ref, ok := f.exprManifests[resolved.Id()]; ok && !f.mutatedManifests[ref.declID] {
			return ref.data
		}
	}
	return nil
}

func (f *sourceFile) manifestExprData(n *sitter.Node) *manifestData {
	if n == nil {
		return nil
	}
	u := unwrapExpr(n)
	if data := f.manifestNodeData(u); data != nil {
		return data
	}
	if kind(u) == "member_expression" && f.text(u.ChildByFieldName("property")) == "tools" {
		return f.manifestNodeData(u.ChildByFieldName("object"))
	}
	return nil
}

func manifestToolDesc(fact *model.ToolFact) *toolDescSummary {
	if fact == nil {
		return nil
	}
	name := fact.Name
	desc := &toolDescSummary{
		name:           &name,
		desc:           cloneStringPointer(fact.DeclaredDescription),
		descPresent:    fact.DeclaredDescription != nil,
		title:          cloneStringPointer(fact.DeclaredTitle),
		manifestFact:   fact,
		manifestDecl:   cloneLocation(fact.DeclarationLocation),
		configComplete: true,
		hasAnnotations: fact.Annotations.Title != nil || fact.Annotations.ReadOnlyHint != nil ||
			fact.Annotations.DestructiveHint != nil || fact.Annotations.OpenWorldHint != nil ||
			fact.Annotations.IdempotentHint != nil,
	}
	desc.annotations = &annotationSummary{annotations: fact.Annotations}
	desc.metadataBytes = len(fact.Name) + len(fact.RawInputSchema) + len(fact.RawOutputSchema)
	for _, p := range fact.Parameters {
		desc.metadataBytes += 64 + len(p.Name) + len(p.DeclaredType)
		if p.Description != nil {
			desc.metadataBytes += len(*p.Description)
		}
	}
	return desc
}

func cloneStringPointer(s *string) *string {
	if s == nil {
		return nil
	}
	copy := *s
	return &copy
}

type manualListReturn struct {
	ret *sitter.Node
	env *scope
}

// recordManualJSONRPCListReturn defers MCP_TOOLS-style array extraction until
// after the full walk has populated constant references inside the return.
func (f *sourceFile) recordManualJSONRPCListReturn(ret *sitter.Node, env *scope) {
	if ret == nil || f.remaining < 0 || len(f.manualListReturns) >= 64 {
		return
	}
	if !f.inToolsListBranch(ret) {
		return
	}
	f.manualListReturns = append(f.manualListReturns, manualListReturn{ret: ret, env: env})
}

func (f *sourceFile) processManualListReturns() {
	for _, item := range f.manualListReturns {
		if item.ret == nil || f.remaining < 0 || len(f.pendingListings) >= 64 {
			break
		}
		expr := unwrapExpr(first(item.ret))
		if kind(expr) != "object" {
			if resolved := f.constantValue(expr); resolved != nil {
				expr = unwrapExpr(resolved)
			}
		}
		if kind(expr) != "object" {
			continue
		}
		obj := f.object(expr)
		toolsNode := obj.values["tools"]
		if toolsNode == nil {
			if resultNode := obj.values["result"]; resultNode != nil {
				res := unwrapExpr(resultNode)
				if kind(res) == "object" {
					toolsNode = f.object(res).values["tools"]
				}
			}
		}
		if toolsNode == nil {
			continue
		}
		listExpr := f.buildToolListExpr(toolsNode, constTrail{}, 0, false)
		if listExpr == nil {
			continue
		}
		f.remaining -= 48
		f.pendingListings = append(f.pendingListings, pendingListing{
			site:          *f.location(item.ret),
			expr:          listExpr,
			manualJSONRPC: true,
		})
	}
	f.manualListReturns = nil
}

func (f *sourceFile) inToolsListBranch(ret *sitter.Node) bool {
	cur := ret
	for depth := 0; cur != nil && depth < 16; depth++ {
		parent := cur.Parent()
		if parent == nil {
			return false
		}
		switch parent.Kind() {
		case "if_statement":
			if parent.ChildByFieldName("consequence") != nil && parent.ChildByFieldName("consequence").Id() == cur.Id() {
				return f.toolsListCondition(parent.ChildByFieldName("condition"))
			}
			cur = parent
		case "switch_case":
			if val := parent.ChildByFieldName("value"); val != nil {
				if lit := f.literal(val); lit != nil && *lit == "tools/list" {
					return true
				}
			}
			cur = parent
		case "statement_block", "else_clause", "switch_body", "switch_statement", "arguments":
			if parent.Kind() == "switch_body" {
				return false
			}
			cur = parent
		case "return_statement":
			cur = parent
		default:
			if parent.Id() != cur.Id() && parent.Kind() == "statement_block" {
				cur = parent
				continue
			}
			cur = parent
		}
	}
	return false
}

func (f *sourceFile) toolsListCondition(cond *sitter.Node) bool {
	cond = unwrapExpr(cond)
	if kind(cond) != "binary_expression" {
		return false
	}
	op := f.text(cond.ChildByFieldName("operator"))
	if op != "==" && op != "===" {
		return false
	}
	left, right := unwrapExpr(cond.ChildByFieldName("left")), unwrapExpr(cond.ChildByFieldName("right"))
	if lit := f.literal(right); lit != nil && *lit == "tools/list" {
		return kind(left) != "string" && kind(left) != "template_string"
	}
	if lit := f.literal(left); lit != nil && *lit == "tools/list" {
		return kind(right) != "string" && kind(right) != "template_string"
	}
	return false
}
