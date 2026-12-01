// Package python extracts static MCP tool metadata from an ingest snapshot.
package python

import (
	"bytes"
	"context"
	"fmt"
	"iter"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	sitter "github.com/tree-sitter/go-tree-sitter"
	grammar "github.com/tree-sitter/tree-sitter-python/bindings/go"

	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

const (
	maxDepth    = 512
	fileTimeout = 5 * time.Second
)

type Result struct {
	Matches                 []opengrep.SinkMatch
	Tools                   []model.ToolFact
	ParseErrors             []model.ParseError
	UnresolvedDescriptions  []model.UnresolvedDescription
	UnresolvedRegistrations []model.UnresolvedRegistration
	CrossFileHelperCalls    []model.HelperCall
}

// Extract reads only the bounded, private snapshot. A file that cannot be
// parsed contributes a coverage record and never publishes partial facts.
func Extract(ctx context.Context, snap *ingest.Snapshot) (Result, error) {
	return ExtractWithMatches(ctx, snap, nil)
}

// ExtractWithMatches joins engine spans while each snapshot file's CST is open.
func ExtractWithMatches(ctx context.Context, snap *ingest.Snapshot, matches []opengrep.SinkMatch) (Result, error) {
	byFile := make(map[string][]opengrep.SinkMatch)
	for _, m := range matches {
		byFile[m.Span.Path] = append(byFile[m.Span.Path], m)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	p := sitter.NewParser()
	defer p.Close()
	if err := p.SetLanguage(sitter.NewLanguage(grammar.Language())); err != nil {
		return Result{}, fmt.Errorf("initialize Python grammar: %w", err)
	}
	modules := snapshotModules(snap.Files)
	var result Result
	for _, path := range snap.Files {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		if lang, _ := ingest.LanguageForPath(path); lang != model.LangPython {
			continue
		}
		data, err := snap.Root().ReadFile(path)
		if err != nil {
			return Result{}, fmt.Errorf("read snapshot %q: %w", path, err)
		}
		f := sourceFile{data: data, path: path, modules: modules, rawSinks: byFile[path]}
		reason := f.parse(ctx, p)
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		if reason != "" {
			result.ParseErrors = append(result.ParseErrors, model.ParseError{
				Path: path, Engine: string(model.SourceTreeSitter), Reason: reason,
			})
			continue
		}
		result.UnresolvedRegistrations = append(result.UnresolvedRegistrations, f.registrations...)
		result.CrossFileHelperCalls = append(result.CrossFileHelperCalls, f.helperCalls...)
		result.Tools = append(result.Tools, f.tools...)
		result.Matches = append(result.Matches, f.matches...)
		if f.sinkSpanGap {
			result.ParseErrors = append(result.ParseErrors, model.ParseError{Path: path, Engine: "opengrep", Reason: "unresolved_sink_span"})
		}
		if f.taintGap {
			result.ParseErrors = append(result.ParseErrors, model.ParseError{Path: path, Engine: "opengrep", Reason: "unresolved_taint_parameter"})
		}
		result.UnresolvedDescriptions = append(result.UnresolvedDescriptions, f.gaps...)
	}
	return result, nil
}

type sourceFile struct {
	rawSinks, matches     []opengrep.SinkMatch
	callSinks             map[uintptr][]indexedSink
	bodySinks             map[uintptr][]opengrep.SinkMatch
	taintGap, sinkSpanGap bool
	data                  []byte
	path                  string
	tools                 []model.ToolFact
	gaps                  []model.UnresolvedDescription
	ordinals              map[string]int
	expanded              int
	unknown               int
	registrations         []model.UnresolvedRegistration
	modules               map[string]string
	helperCalls           []model.HelperCall
	helperRefs            []helperReference
	bodyModules           map[uintptr]map[string]struct{}
	handlers              []handlerUse
	lowHandlers           map[uintptr]lowHandler
	listings              []listedTool
	serverClasses         map[uintptr]bool
}

func (f *sourceFile) parse(ctx context.Context, p *sitter.Parser) string {
	if !utf8.Valid(f.data) {
		return "invalid_utf8"
	}
	if bytes.IndexByte(f.data, 0) >= 0 {
		return "nul_byte"
	}
	ctx, cancel := context.WithTimeout(ctx, fileTimeout)
	defer cancel()
	// The native timeout also bounds error recovery between input reads.
	p.SetTimeoutMicros(uint64(fileTimeout / time.Microsecond))
	defer p.Reset()
	// The binding retains every input chunk until the parse returns.
	// Bound repeated reads as well as the original snapshot file.
	readBudget := 16 << 20
	tree := p.ParseWith(func(offset int, _ sitter.Point) []byte {
		if offset >= len(f.data) || ctx.Err() != nil {
			return nil
		}
		chunk := f.data[offset:min(offset+4096, len(f.data))]
		readBudget -= len(chunk)
		if readBudget < 0 {
			return nil
		}
		return chunk
	}, nil)
	if tree != nil {
		defer tree.Close()
	}
	if readBudget < 0 {
		return "resource_limit"
	}
	if tree == nil || ctx.Err() != nil {
		return "timeout"
	}
	root := tree.RootNode()
	if root.HasError() {
		return "syntax_error"
	}
	if reason := f.indexSinks(ctx, root); reason != "" {
		return reason
	}
	f.ordinals = make(map[string]int)
	cursor := root.Walk()
	defer cursor.Close()
	f.bodyModules = make(map[uintptr]map[string]struct{})
	f.lowHandlers = make(map[uintptr]lowHandler)
	f.serverClasses = make(map[uintptr]bool)
	if reason := f.walk(ctx, cursor, 0, &scope{names: make(map[string]binding)}, walkState{}); reason != "" {
		return reason
	}
	if !f.resolveHelpers(ctx) || !f.finishHandlers(ctx) || !f.joinSinks(ctx) {
		if ctx.Err() != nil {
			return "timeout"
		}
		return "resource_limit"
	}
	return ""
}

// A group of imports can repeat a long module prefix, and stacked decorators
// can repeat a handler's entire signature and docstring in the inventory.
func (f *sourceFile) allowExpansion(size int) bool {
	f.expanded += size
	return f.expanded <= max(64<<10, 8*len(f.data))
}

// The cursor visits siblings in linear time and recursion stops at maxDepth.
func (f *sourceFile) walk(ctx context.Context, c *sitter.TreeCursor, depth int, env *scope, state walkState) string {
	if depth > maxDepth {
		return "depth_exceeded"
	}
	if ctx.Err() != nil {
		return "timeout"
	}
	n := c.Node()
	switch n.Kind() {
	case "import_from_statement", "import_statement":
		if !f.bindImport(n, env) {
			return "resource_limit"
		}
	case "assignment":
		left := n.ChildByFieldName("left")
		if left.Kind() == "identifier" {
			var b binding
			right := n.ChildByFieldName("right")
			if right != nil && right.Kind() == "call" {
				fnNode := right.ChildByFieldName("function")
				constructor := env.resolve(f.text(fnNode))
				switch {
				case isConstructor(constructor):
					b.qualified = serverInstance
				case fnNode != nil && fnNode.Kind() == "identifier" && env.lookup(f.text(fnNode)).subclass:
					b.qualified = serverInstance
				case constructor == "mcp.server.Server" || constructor == "mcp.server.lowlevel.Server" || constructor == "mcp.server.lowlevel.server.Server":
					b.low = &lowServer{branches: make(map[string]*sitter.Node)}
				}
			}
			env.names[f.text(left)] = b
		}
	case "for_statement":
		state.loop = true
		if target := n.ChildByFieldName("left"); target.Kind() == "identifier" {
			env.names[f.text(target)] = binding{}
		}
	case "while_statement", "list_comprehension", "set_comprehension", "dictionary_comprehension", "generator_expression":
		state.loop = true
	case "call":
		if !f.observeSinks(n, env, state) || !f.addTool(n, env, state.loop) || !f.observeHelper(n, env, state.body) {
			return "resource_limit"
		}
	case "decorator":
		if !f.decorator(n, env, state.loop) {
			return "resource_limit"
		}
	case "return_statement":
		if state.low.list && !f.listReturn(n, env, state) {
			return "resource_limit"
		}
	case "block":
		state = f.enterBlock(n, state, env)
	case "lambda":
		state = walkState{}
		env = &scope{parent: env, names: make(map[string]binding)}
	case "class_definition", "function_definition":
		state = walkState{}
		var b binding
		switch n.Kind() {
		case "class_definition":
			b.subclass = f.isServerSubclass(n, env)
			if b.subclass {
				f.serverClasses[n.Id()] = true
			}
		case "function_definition":
			b.fn = f.function(n, env)
		}
		env.names[f.text(n.ChildByFieldName("name"))] = b
		env = &scope{parent: env, names: make(map[string]binding)}
		if params := n.ChildByFieldName("parameters"); params != nil {
			for param := range children(params) {
				if name := parameterName(param); name != nil {
					env.names[f.text(name)] = binding{}
				}
			}
			if n.Kind() == "function_definition" && f.isServerMethod(n) {
				if first := firstChild(params); first != nil &&
					first.Kind() != "list_splat_pattern" && first.Kind() != "dictionary_splat_pattern" {
					if ident := parameterName(first); ident != nil {
						env.names[f.text(ident)] = binding{qualified: serverInstance}
					}
				}
			}
		}
		if h := f.lowHandlers[n.Id()]; h.param != "" {
			env.names[h.param] = binding{dispatch: h.server}
		}
	}
	if c.GotoFirstChild() {
		for {
			if reason := f.walk(ctx, c, depth+1, env, state); reason != "" {
				return reason
			}
			if !c.GotoNextSibling() {
				break
			}
		}
		c.GotoParent()
	}
	return ""
}

// Bind imported symbols to qualified names and invalidate a binding on
// reassignment. An unrelated object with a .tool method is not an MCP server.
type scope struct {
	names  map[string]binding
	parent *scope
}

const serverInstance = "<MCP instance>"

type binding struct {
	qualified string
	fn        *functionDef
	low       *lowServer
	dispatch  *lowServer
	subclass  bool
}

func (s *scope) lookup(name string) binding {
	for ; s != nil; s = s.parent {
		if b, ok := s.names[name]; ok {
			return b
		}
	}
	return binding{}
}

func (s *scope) resolve(name string) string {
	first, rest, dotted := strings.Cut(name, ".")
	bound := s.lookup(first).qualified
	if dotted && bound != "" {
		return bound + "." + rest
	}
	return bound
}

func isConstructor(name string) bool {
	last := name[strings.LastIndex(name, ".")+1:]
	return (last == "FastMCP" || last == "MCPServer") &&
		(strings.HasPrefix(name, "mcp.") || strings.HasPrefix(name, "fastmcp."))
}

func (f *sourceFile) isServerSubclass(n *sitter.Node, env *scope) bool {
	for base := range children(n.ChildByFieldName("superclasses")) {
		switch base.Kind() {
		case "identifier":
			name := f.text(base)
			if isConstructor(env.resolve(name)) || env.lookup(name).subclass {
				return true
			}
		case "attribute":
			if isConstructor(env.resolve(f.text(base))) {
				return true
			}
		}
	}
	return false
}

func (f *sourceFile) isServerMethod(fn *sitter.Node) bool {
	parent := fn.Parent()
	if parent != nil && parent.Kind() == "decorated_definition" {
		for child := range children(parent) {
			if child.Kind() != "decorator" {
				continue
			}
			expr := firstChild(child)
			if expr != nil && (f.text(expr) == "staticmethod" || f.text(expr) == "classmethod") {
				return false
			}
		}
		parent = parent.Parent()
	}
	if parent == nil || parent.Kind() != "block" {
		return false
	}
	classDef := parent.Parent()
	return classDef != nil && classDef.Kind() == "class_definition" && f.serverClasses[classDef.Id()]
}

func (f *sourceFile) bindImport(n *sitter.Node, env *scope) bool {
	module := n.ChildByFieldName("module_name")
	prefix := f.text(module)
	for child := range children(n) {
		if module != nil && child.StartByte() == module.StartByte() {
			continue
		}
		var name, alias string
		switch child.Kind() {
		case "aliased_import":
			name = f.text(child.ChildByFieldName("name"))
			alias = f.text(child.ChildByFieldName("alias"))
		case "dotted_name":
			name = f.text(child)
			alias, _, _ = strings.Cut(name, ".")
			if module == nil {
				name = alias
			}
		default:
			continue
		}
		if module != nil {
			if !f.allowExpansion(len(prefix)) {
				return false
			}
			if strings.HasSuffix(prefix, ".") {
				name = prefix + name
			} else {
				name = prefix + "." + name
			}
		}
		env.names[alias] = binding{qualified: name}
	}
	return true
}

func children(n *sitter.Node) iter.Seq[*sitter.Node] {
	return func(yield func(*sitter.Node) bool) {
		if n == nil {
			return
		}
		c := n.Walk()
		defer c.Close()
		for ok := c.GotoFirstChild(); ok; ok = c.GotoNextSibling() {
			child := c.Node()
			if child.IsNamed() && child.Kind() != "comment" && !yield(child) {
				return
			}
		}
	}
}

func firstChild(n *sitter.Node) *sitter.Node {
	for child := range children(n) {
		return child
	}
	return nil
}

func (f *sourceFile) text(n *sitter.Node) string {
	if n == nil {
		return ""
	}
	return n.Utf8Text(f.data)
}

func (f *sourceFile) keyword(args *sitter.Node, name string) *sitter.Node {
	for arg := range children(args) {
		if arg.Kind() == "keyword_argument" && f.text(arg.ChildByFieldName("name")) == name {
			return arg.ChildByFieldName("value")
		}
	}
	return nil
}

func docstring(fn *sitter.Node) *sitter.Node {
	statement := firstChild(fn.ChildByFieldName("body"))
	if statement == nil || statement.Kind() != "expression_statement" {
		return nil
	}
	expr := firstChild(statement)
	inner := expr
	for depth := 0; inner != nil && inner.Kind() == "parenthesized_expression"; depth++ {
		if depth >= maxDepth {
			return nil
		}
		inner = firstChild(inner)
	}
	if inner == nil {
		return nil
	}
	switch inner.Kind() {
	case "string", "concatenated_string":
		return expr
	default:
		return nil
	}
}

func (f *sourceFile) description(id, field string, expr *sitter.Node) (*string, bool) {
	if expr == nil {
		return nil, true // Known absence, distinct from an unevaluable expression.
	}
	s := f.literal(expr)
	if s == nil {
		f.gaps = append(f.gaps, model.UnresolvedDescription{ToolID: id, Field: field})
	}
	return s, s != nil
}

func parameterName(n *sitter.Node) *sitter.Node {
	if name := n.ChildByFieldName("name"); name != nil {
		return name
	}
	if n.Kind() == "typed_parameter" {
		n = firstChild(n)
	}
	if n.Kind() == "list_splat_pattern" || n.Kind() == "dictionary_splat_pattern" {
		n = firstChild(n)
	}
	if n.Kind() == "identifier" {
		return n
	}
	return nil // Positional-only and keyword-only separators have no name.
}

func (f *sourceFile) parameter(name string, n *sitter.Node, env *scope) model.Parameter {
	typ := n.ChildByFieldName("type")
	param := model.Parameter{Name: name, DeclaredType: f.text(typ), DescriptionResolved: true}
	generic := firstChild(typ)
	if generic == nil {
		return param
	}
	var items iter.Seq[*sitter.Node]
	var head *sitter.Node
	switch generic.Kind() {
	case "generic_type":
		head = generic.NamedChild(0)
		items = children(generic.NamedChild(1))
	case "subscript":
		head = generic.ChildByFieldName("value")
		items = children(generic)
	default:
		return param
	}
	symbol := env.resolve(f.text(head))
	if symbol != "typing.Annotated" && symbol != "typing_extensions.Annotated" {
		return param
	}
	first := true
	sawUnresolved := false
	for item := range items {
		if item.StartByte() == head.StartByte() {
			continue
		}
		if first {
			param.DeclaredType = f.text(item)
			first = false
			continue
		}
		expr := item
		if expr.Kind() == "type" {
			expr = firstChild(expr)
		}
		if expr == nil {
			continue
		}
		if expr.Kind() == "call" {
			if env.resolve(f.text(expr.ChildByFieldName("function"))) != "pydantic.Field" {
				continue
			}
			fargs := expr.ChildByFieldName("arguments")
			desc := f.keyword(fargs, "description")
			if desc == nil {
				if keywordSplat(fargs) != nil {
					sawUnresolved = true
				}
				continue
			}
			if desc.Kind() == "none" {
				continue
			}
			if s := f.literal(desc); s != nil {
				param.Description = s
				param.DescriptionResolved = true
				return param
			}
			sawUnresolved = true
			continue
		}
		if s := f.literal(expr); s != nil {
			param.Description = s
			param.DescriptionResolved = true
			return param
		}
		switch expr.Kind() {
		case "string", "concatenated_string", "parenthesized_expression", "binary_operator", "identifier", "attribute", "subscript":
			sawUnresolved = true
		}
	}
	if sawUnresolved {
		param.DescriptionResolved = false
	}
	return param
}

func (f *sourceFile) isContextParam(n *sitter.Node, env *scope) bool {
	return f.isContextType(n.ChildByFieldName("type"), env, 0)
}

func isNoneType(n *sitter.Node) bool {
	for depth := 0; n != nil && (n.Kind() == "type" || n.Kind() == "parenthesized_expression"); depth++ {
		if depth >= maxDepth {
			return false
		}
		n = firstChild(n)
	}
	return n != nil && n.Kind() == "none"
}

func (f *sourceFile) isContextType(n *sitter.Node, env *scope, depth int) bool {
	if n == nil || depth > maxDepth {
		return false
	}
	switch n.Kind() {
	case "type", "parenthesized_expression":
		return f.isContextType(firstChild(n), env, depth+1)
	case "identifier", "attribute":
		sym := env.resolve(f.text(n))
		return strings.HasSuffix(sym, ".Context") && (strings.HasPrefix(sym, "mcp.") || strings.HasPrefix(sym, "fastmcp."))
	case "generic_type", "subscript":
		var head *sitter.Node
		var items iter.Seq[*sitter.Node]
		if n.Kind() == "generic_type" {
			head = n.NamedChild(0)
			items = children(n.NamedChild(1))
		} else {
			head = n.ChildByFieldName("value")
			items = children(n)
		}
		sym := env.resolve(f.text(head))
		if strings.HasSuffix(sym, ".Context") && (strings.HasPrefix(sym, "mcp.") || strings.HasPrefix(sym, "fastmcp.")) {
			return true
		}
		switch sym {
		case "typing.Annotated", "typing_extensions.Annotated", "typing.Optional", "typing_extensions.Optional":
			for item := range items {
				if head != nil && item.StartByte() == head.StartByte() {
					continue
				}
				return f.isContextType(item, env, depth+1)
			}
		case "typing.Union", "typing_extensions.Union":
			var args []*sitter.Node
			for item := range items {
				if head != nil && item.StartByte() == head.StartByte() {
					continue
				}
				args = append(args, item)
			}
			return len(args) == 2 && ((isNoneType(args[0]) && f.isContextType(args[1], env, depth+1)) ||
				(isNoneType(args[1]) && f.isContextType(args[0], env, depth+1)))
		}
	case "binary_operator":
		if op := n.ChildByFieldName("operator"); op == nil || f.text(op) != "|" {
			return false
		}
		left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
		return (isNoneType(left) && f.isContextType(right, env, depth+1)) ||
			(isNoneType(right) && f.isContextType(left, env, depth+1))
	}
	return false
}

// literal accepts one Unicode string. Dynamic expressions and unsupported
// escapes stay unresolved so downstream rules only see known text.
func (f *sourceFile) literal(n *sitter.Node) *string {
	for depth := 0; n != nil && n.Kind() == "parenthesized_expression"; depth++ {
		if depth >= maxDepth {
			return nil
		}
		n = firstChild(n)
	}
	if n == nil || n.Kind() != "string" {
		return nil
	}
	start := n.NamedChild(0)
	end := n.NamedChild(n.NamedChildCount() - 1)
	prefix := strings.TrimRight(strings.ToLower(f.text(start)), "'\"")
	body := strings.ReplaceAll(string(f.data[start.EndByte():end.StartByte()]), "\r\n", "\n")
	body = strings.ReplaceAll(body, "\r", "\n")
	switch prefix {
	case "r":
		return &body
	case "", "u":
		return decodeEscapes(body)
	default:
		return nil
	}
}

func decodeEscapes(s string) *string {
	var out strings.Builder
	for {
		before, rest, found := strings.Cut(s, "\\")
		out.WriteString(before)
		if !found {
			break
		}
		if rest == "" {
			return nil
		}
		ch := rest[0]
		s = rest[1:]
		switch ch {
		case '\n':
		case '\\', '\'', '"':
			out.WriteByte(ch)
		case 'a', 'b', 'f', 'n', 'r', 't', 'v':
			out.WriteByte("\a\b\f\n\r\t\v"[strings.IndexByte("abfnrtv", ch)])
		case 'x', 'u', 'U':
			width := map[byte]int{'x': 2, 'u': 4, 'U': 8}[ch]
			if len(s) < width {
				return nil
			}
			value, err := strconv.ParseUint(s[:width], 16, 32)
			if err != nil || value > utf8.MaxRune || !utf8.ValidRune(rune(value)) {
				return nil
			}
			out.WriteRune(rune(value))
			s = s[width:]
		case 'N':
			return nil // Unicode character names require a separate database.
		case '0', '1', '2', '3', '4', '5', '6', '7':
			length := 1
			for length < min(3, len(rest)) && rest[length] >= '0' && rest[length] <= '7' {
				length++
			}
			value, _ := strconv.ParseUint(rest[:length], 8, 16)
			out.WriteRune(rune(value))
			s = rest[length:]
		default:
			out.WriteByte('\\') // Python preserves unrecognized escapes.
			out.WriteByte(ch)
		}
	}
	value := out.String()
	return &value
}
