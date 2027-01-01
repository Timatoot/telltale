package python

import (
	"encoding/json"
	"path"
	"slices"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
)

type manifestData struct {
	path      string
	tools     []model.ToolFact
	resources []model.ResourceFact
}

func pyCloneStringPtr(s *string) *string {
	if s == nil {
		return nil
	}
	copy := *s
	return &copy
}

func pyCloneLocation(loc *model.Location) *model.Location {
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

func manifestToolDescriptor(fact *model.ToolFact, manifest bool) *toolDescriptor {
	if fact == nil {
		return nil
	}
	name := fact.Name
	desc := &toolDescriptor{
		name:                &name,
		declaredDescription: pyCloneStringPtr(fact.DeclaredDescription),
		descriptionResolved: true,
		annotations:         fact.Annotations,
		declaredTitle:       pyCloneStringPtr(fact.DeclaredTitle),
		parameters:          slices.Clone(fact.Parameters),
		rawInputSchema:      slices.Clone(fact.RawInputSchema),
		rawOutputSchema:     slices.Clone(fact.RawOutputSchema),
		location:            pyCloneLocation(fact.DeclarationLocation),
		manifest:            manifest,
	}
	if desc.location == nil {
		desc.location = &model.Location{Path: "", StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 1}
	}
	desc.metadataBytes = 128 + len(fact.Name) + len(fact.RawInputSchema) + len(fact.RawOutputSchema)
	if desc.declaredDescription != nil {
		desc.metadataBytes += len(*desc.declaredDescription)
	}
	if desc.declaredTitle != nil {
		desc.metadataBytes += len(*desc.declaredTitle)
	}
	for _, p := range desc.parameters {
		desc.metadataBytes += 64 + len(p.Name) + len(p.DeclaredType)
		if p.Description != nil {
			desc.metadataBytes += len(*p.Description)
		}
	}
	return desc
}

func (f *sourceFile) manifestDataExpr(data *manifestData, loc model.Location) *toolListExpr {
	if data == nil {
		return nil
	}
	descs := make([]*toolDescriptor, 0, len(data.tools))
	for i := range data.tools {
		desc := manifestToolDescriptor(&data.tools[i], true)
		if desc == nil {
			return nil
		}
		descs = append(descs, desc)
	}
	return &toolListExpr{kind: toolListManifest, manifestTools: descs, location: loc}
}

func (f *sourceFile) isJSONLoadCall(n *sitter.Node, env *scope) (*sitter.Node, bool) {
	if n == nil || n.Kind() != "call" || env == nil {
		return nil, false
	}
	fn := n.ChildByFieldName("function")
	if fn == nil {
		return nil, false
	}
	fn = unwrapPyParens(fn)
	name := f.text(fn)
	resolved := env.resolve(name)
	last := name[strings.LastIndex(name, ".")+1:]
	if last != "loads" && last != "load" {
		return nil, false
	}
	accept := resolved == "json."+last
	if !accept {
		if b := env.lookup(firstSegment(name)); b.qualified == "json" || strings.HasPrefix(resolved, "json.") {
			accept = strings.HasSuffix(resolved, "."+last)
		}
	}
	if !accept && (name == "json."+last) {
		accept = true
	}
	if !accept {
		return nil, false
	}
	args := n.ChildByFieldName("arguments")
	if args == nil {
		return nil, false
	}
	var arg *sitter.Node
	count := 0
	for child := range children(args) {
		if child.Kind() == "dictionary_splat" || child.Kind() == "list_splat" || child.Kind() == "keyword_argument" {
			return nil, false
		}
		count++
		arg = child
	}
	if count != 1 || arg == nil {
		return nil, false
	}
	return arg, true
}

func firstSegment(name string) string {
	first, _, _ := strings.Cut(name, ".")
	return first
}

func unwrapPyParens(n *sitter.Node) *sitter.Node {
	for depth := 0; n != nil && n.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		n = firstChild(n)
	}
	return n
}

func (f *sourceFile) parseJSONManifestLoad(n *sitter.Node, env *scope) (*manifestData, bool) {
	arg, ok := f.isJSONLoadCall(n, env)
	if !ok {
		return nil, false
	}
	arg = unwrapPyParens(arg)
	if arg == nil {
		return nil, false
	}
	if lit := f.literal(arg); lit != nil {
		tools, resources, ok := facts.ParseToolManifestJSON([]byte(*lit), f.path)
		if !ok {
			return nil, false
		}
		return &manifestData{path: f.path, tools: tools, resources: resources}, true
	}
	return f.manifestFromReadExpr(arg, env)
}

func (f *sourceFile) manifestFromReadExpr(n *sitter.Node, env *scope) (*manifestData, bool) {
	n = unwrapPyParens(n)
	if n == nil {
		return nil, false
	}
	pathNode := n
	if n.Kind() == "call" {
		fn := n.ChildByFieldName("function")
		if fn != nil && fn.Kind() == "attribute" {
			method := f.text(fn.ChildByFieldName("attribute"))
			switch method {
			case "read", "read_text", "read_bytes":
				pathNode = fn.ChildByFieldName("object")
			}
		} else if fn != nil && fn.Kind() == "identifier" && f.text(fn) == "open" {
			pathNode = firstChild(n.ChildByFieldName("arguments"))
		}
	}
	if pathNode != nil && pathNode.Kind() == "call" {
		fn := pathNode.ChildByFieldName("function")
		if fn != nil && fn.Kind() == "identifier" && f.text(fn) == "open" {
			pathNode = firstChild(pathNode.ChildByFieldName("arguments"))
		}
	}
	if pathNode == nil {
		return nil, false
	}
	ref, anchored, ok := f.evalManifestPath(pathNode, env, 0)
	if !ok || ref == "" {
		return nil, false
	}
	if anchored {
		return lookupManifest(f.manifests, "", ref, false)
	}
	return lookupManifest(f.manifests, f.path, ref, true)
}

func (f *sourceFile) evalManifestPath(n *sitter.Node, env *scope, depth int) (string, bool, bool) {
	if n == nil || depth > maxConstDepth+2 || env == nil || f.remaining < 0 {
		return "", false, false
	}
	n = unwrapPyParens(n)
	switch n.Kind() {
	case "string", "concatenated_string":
		if lit := f.literal(n); lit != nil {
			return *lit, false, true
		}
		return "", false, false
	case "identifier":
		name := f.text(n)
		if name == "__file__" {
			return f.path, true, true
		}
		b := env.lookup(name)
		if !f.isVarMutated(name, env) {
			if b.constant != nil {
				return *b.constant, false, true
			}
			if b.constVal != nil {
				if s := evalLocalConstString(b.constVal, &f.remaining, 0); s != nil {
					return *s, false, true
				}
			}
		}
		return "", false, false
	case "attribute":
		attr := f.text(n.ChildByFieldName("attribute"))
		obj := n.ChildByFieldName("object")
		if attr == "parent" {
			value, anchored, ok := f.evalManifestPath(obj, env, depth+1)
			if !ok {
				return "", false, false
			}
			parent := path.Dir(value)
			if parent == "." {
				parent = ""
			}
			return parent, anchored, true
		}
		return "", false, false
	case "binary_operator":
		op := n.ChildByFieldName("operator")
		if op == nil || f.text(op) != "/" {
			return "", false, false
		}
		left, leftAnchored, lok := f.evalManifestPath(n.ChildByFieldName("left"), env, depth+1)
		right, rightAnchored, rok := f.evalManifestPath(n.ChildByFieldName("right"), env, depth+1)
		if !lok || !rok || rightAnchored {
			return "", false, false
		}
		joined := path.Join(left, right)
		return joined, leftAnchored, true
	case "call":
		fn := n.ChildByFieldName("function")
		if fn == nil {
			return "", false, false
		}
		fn = unwrapPyParens(fn)
		switch fn.Kind() {
		case "identifier":
			name := f.text(fn)
			switch name {
			case "Path":
				args := n.ChildByFieldName("arguments")
				if args == nil {
					return "", false, false
				}
				value := ""
				anchored := false
				count := 0
				for arg := range children(args) {
					if arg.Kind() == "keyword_argument" || arg.Kind() == "list_splat" || arg.Kind() == "dictionary_splat" {
						return "", false, false
					}
					count++
					segment, segAnchored, ok := f.evalManifestPath(arg, env, depth+1)
					if !ok {
						return "", false, false
					}
					if segAnchored {
						anchored = true
					}
					if value == "" {
						value = segment
					} else {
						value = path.Join(value, segment)
					}
				}
				if count == 0 {
					return "", false, false
				}
				return value, anchored, true
			case "open", "str":
				args := n.ChildByFieldName("arguments")
				if args == nil {
					return "", false, false
				}
				return f.evalManifestPath(firstChild(args), env, depth+1)
			case "files":
				return f.importlibFilesBase(n, env, depth+1)
			}
		case "attribute":
			method := f.text(fn.ChildByFieldName("attribute"))
			obj := fn.ChildByFieldName("object")
			switch method {
			case "resolve", "absolute":
				return f.evalManifestPath(obj, env, depth+1)
			case "joinpath":
				value, anchored, ok := f.evalManifestPath(obj, env, depth+1)
				if !ok {
					return "", false, false
				}
				added := false
				for arg := range children(n.ChildByFieldName("arguments")) {
					if arg.Kind() == "keyword_argument" || arg.Kind() == "list_splat" || arg.Kind() == "dictionary_splat" {
						return "", false, false
					}
					segment, segAnchored, ok := f.evalManifestPath(arg, env, depth+1)
					if !ok || segAnchored {
						return "", false, false
					}
					value = path.Join(value, segment)
					added = true
				}
				if !added {
					return "", false, false
				}
				return value, anchored, true
			case "with_name":
				value, anchored, ok := f.evalManifestPath(obj, env, depth+1)
				if !ok {
					return "", false, false
				}
				args := n.ChildByFieldName("arguments")
				nameNode := firstChild(args)
				if nameNode == nil {
					return "", false, false
				}
				name := f.literal(nameNode)
				if name == nil || *name == "" || strings.ContainsAny(*name, "/\\") {
					return "", false, false
				}
				if anchored && (value == f.path || path.Ext(value) != "") {
					value = path.Dir(value)
					if value == "." {
						value = ""
					}
				}
				return path.Join(value, *name), anchored, true
			case "read", "read_text", "read_bytes":
				return f.evalManifestPath(obj, env, depth+1)
			case "files":
				if strings.Contains(f.text(obj), "resources") || strings.Contains(f.text(obj), "importlib") {
					return f.importlibFilesBase(n, env, depth+1)
				}
			}
		}
	}
	return "", false, false
}

func pyPackagePath(pkg string) string {
	pkg = strings.TrimSpace(strings.TrimLeft(pkg, "."))
	if pkg == "" || strings.ContainsAny(pkg, "\\\x00") {
		return ""
	}
	pkg = strings.ReplaceAll(pkg, ".", "/")
	cleaned := path.Clean(pkg)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return ""
	}
	return cleaned
}

func (f *sourceFile) importlibFilesBase(call *sitter.Node, env *scope, depth int) (string, bool, bool) {
	args := call.ChildByFieldName("arguments")
	base := path.Dir(f.path)
	if base == "." {
		base = ""
	}
	first := firstChild(args)
	if first != nil {
		if lit := f.literal(first); lit != nil {
			base = pyPackagePath(*lit)
		} else if first.Kind() == "identifier" {
			switch f.text(first) {
			case "__package__", "__name__", "__file__":
			default:
				return "", false, false
			}
		} else if first.Kind() != "none" {
			return "", false, false
		}
	}
	_ = env
	_ = depth
	return base, true, true
}

func (f *sourceFile) toolListHelperSymbol(call *sitter.Node, env *scope) (symbol, bool) {
	if call == nil || call.Kind() != "call" || env == nil {
		return symbol{}, false
	}
	args := call.ChildByFieldName("arguments")
	if args == nil {
		return symbol{}, false
	}
	for arg := range children(args) {
		if arg.Kind() == "keyword_argument" || arg.Kind() == "list_splat" || arg.Kind() == "dictionary_splat" {
			return symbol{}, false
		}
		return symbol{}, false
	}
	fn := unwrapPyParens(call.ChildByFieldName("function"))
	switch fn.Kind() {
	case "identifier":
		name := f.text(fn)
		b := env.lookup(name)
		if b.imported.file != "" && b.imported.name != "" {
			return b.imported, true
		}
		if b.fn != nil {
			if fnName := f.text(b.fn.node.ChildByFieldName("name")); fnName != "" && !f.unstable[fnName] {
				return symbol{file: f.path, name: fnName}, true
			}
		}
		if sym, ok := f.hoistedFunctionRef(fn, env); ok {
			return sym, true
		}
	case "attribute":
		if sym := f.moduleAttrSymbol(fn.ChildByFieldName("object"), f.text(fn.ChildByFieldName("attribute")), env); sym.file != "" && sym.name != "" {
			return sym, true
		}
	}
	return symbol{}, false
}

func (f *sourceFile) descriptorFromManifestDict(n *sitter.Node, env *scope) *toolDescriptor {
	if n == nil || n.Kind() != "dictionary" || f.remaining < 0 {
		return nil
	}
	limits := rawSchemaLimits{}
	value, ok := f.rawJSONSchemaValue(n, 0, &limits)
	if !ok {
		return nil
	}
	encoded, err := json.Marshal([]any{value})
	if err != nil || len(encoded) > facts.MaxToolManifestBytes {
		return nil
	}
	tools, _, ok := facts.ParseToolManifestJSON(encoded, f.path)
	if !ok || len(tools) != 1 {
		return nil
	}
	desc := manifestToolDescriptor(&tools[0], false)
	if desc == nil {
		return nil
	}
	desc.location = f.location(n)
	_ = env
	return desc
}

// recordManualJSONRPCListReturn recognizes hand-rolled JSON-RPC handlers with
// `if method == "tools/list": return {"result": {"tools": MCP_TOOLS}}`.
func (f *sourceFile) recordManualJSONRPCListReturn(ret *sitter.Node, env *scope) bool {
	if ret == nil || env == nil || f.remaining < 0 {
		return true
	}
	if !f.inPythonToolsListBranch(ret, env) {
		return true
	}
	expr := firstChild(ret)
	toolsNode := f.toolsValueFromReturnDict(expr)
	if toolsNode == nil {
		return true
	}
	listExpr := f.buildToolListExpr(toolsNode, env, 0)
	if listExpr == nil {
		return true
	}
	if !f.allowExpansion(48 + len(f.path)) {
		return false
	}
	f.listedExprs = append(f.listedExprs, listedExprImport{
		expr:          listExpr,
		location:      f.location(ret),
		before:        len(f.tools),
		manualJSONRPC: true,
	})
	return true
}

func (f *sourceFile) toolsValueFromReturnDict(n *sitter.Node) *sitter.Node {
	n = unwrapPyParens(n)
	if n == nil || n.Kind() != "dictionary" {
		return nil
	}
	for pair := range children(n) {
		if pair.Kind() != "pair" {
			continue
		}
		key := f.literal(pair.ChildByFieldName("key"))
		value := pair.ChildByFieldName("value")
		if key == nil {
			continue
		}
		switch *key {
		case "tools":
			return value
		case "result":
			if nested := f.toolsValueFromReturnDict(value); nested != nil {
				return nested
			}
		}
	}
	return nil
}

func (f *sourceFile) inPythonToolsListBranch(ret *sitter.Node, env *scope) bool {
	child := ret
	for depth := 0; child != nil && depth < 16; depth++ {
		parent := child.Parent()
		if parent == nil {
			return false
		}
		if parent.Kind() == "if_statement" || parent.Kind() == "elif_clause" {
			cons := parent.ChildByFieldName("consequence")
			if cons != nil && cons.Id() == child.Id() {
				if f.isToolsListCondition(parent.ChildByFieldName("condition"), env) {
					return true
				}
			}
		}
		if parent.Kind() == "function_definition" || parent.Kind() == "class_definition" {
			return false
		}
		child = parent
	}
	return false
}

func (f *sourceFile) isToolsListCondition(cond *sitter.Node, env *scope) bool {
	cond = unwrapPyParens(cond)
	if cond == nil || cond.Kind() != "comparison_operator" || cond.ChildCount() != 3 {
		return false
	}
	if cond.Child(1).Kind() != "==" && f.text(cond.Child(1)) != "==" {
		return false
	}
	left, right := cond.Child(0), cond.Child(2)
	if lit := f.metadataLiteral(left, env); lit != nil && *lit == "tools/list" {
		return right.Kind() != "string" && right.Kind() != "concatenated_string"
	}
	if lit := f.metadataLiteral(right, env); lit != nil && *lit == "tools/list" {
		return left.Kind() != "string" && left.Kind() != "concatenated_string"
	}
	return false
}
