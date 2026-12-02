// Package typescript extracts McpServer metadata from snapshot TypeScript and JavaScript.
package typescript

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"iter"
	"os"
	"path"
	"slices"
	"time"
	"unicode/utf8"

	sitter "github.com/tree-sitter/go-tree-sitter"
	js "github.com/tree-sitter/tree-sitter-javascript/bindings/go"
	ts "github.com/tree-sitter/tree-sitter-typescript/bindings/go"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

const (
	maxDepth    = 512
	readLimit   = 16 << 20
	fileTimeout = 5 * time.Second
)

// ExtractWithMatches processes one manifest partition. Engine spans are joined
// when handler sink extraction is implemented in Slice 7.
func ExtractWithMatches(ctx context.Context, root *os.Root, files []string, _ []opengrep.SinkMatch) (facts.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	p := sitter.NewParser()
	defer p.Close()
	var result facts.Result
	for _, filename := range files {
		if err := ctx.Err(); err != nil {
			return facts.Result{}, err
		}
		lang, _ := ingest.LanguageForPath(filename)
		var grammar *sitter.Language
		switch lang {
		case model.LangJavaScript:
			grammar = sitter.NewLanguage(js.Language())
		case model.LangTypeScript:
			if path.Ext(filename) == ".tsx" {
				grammar = sitter.NewLanguage(ts.LanguageTSX())
			} else {
				grammar = sitter.NewLanguage(ts.LanguageTypescript())
			}
		default:
			continue
		}
		if err := p.SetLanguage(grammar); err != nil {
			return facts.Result{}, fmt.Errorf("initialize %s grammar: %w", lang, err)
		}
		data, err := readSource(root, filename)
		if err != nil {
			return facts.Result{}, err
		}
		f := sourceFile{path: filename, lang: lang, data: data, remaining: max(64<<10, 8*len(data)), counts: make(map[string]int)}
		if reason := f.parse(ctx, p); reason != "" {
			result.ParseErrors = append(result.ParseErrors, model.ParseError{Path: filename, Engine: string(model.SourceTreeSitter), Reason: reason})
		} else {
			result.Merge(f.result)
		}
	}
	if err := ctx.Err(); err != nil {
		return facts.Result{}, err
	}
	return result, nil
}

func readSource(root *os.Root, path string) ([]byte, error) {
	file, err := root.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open snapshot %q: %w", path, err)
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, readLimit+1))
	if err != nil {
		return nil, fmt.Errorf("read snapshot %q: %w", path, err)
	}
	return data, nil
}

type sourceFile struct {
	path, lang string
	data       []byte
	remaining  int
	counts     map[string]int
	unnamed    int
	result     facts.Result
}

func (f *sourceFile) parse(ctx context.Context, p *sitter.Parser) string {
	if len(f.data) > readLimit {
		return "resource_limit"
	}
	if !utf8.Valid(f.data) {
		return "invalid_utf8"
	}
	if bytes.IndexByte(f.data, 0) >= 0 {
		return "nul_byte"
	}
	ctx, cancel := context.WithTimeout(ctx, fileTimeout)
	defer cancel()
	p.SetTimeoutMicros(uint64(fileTimeout / time.Microsecond))
	defer p.Reset()
	budget := readLimit
	tree := p.ParseWith(func(offset int, _ sitter.Point) []byte {
		if offset >= len(f.data) || ctx.Err() != nil || budget < 0 {
			return nil
		}
		chunk := f.data[offset:min(offset+4096, len(f.data))]
		budget -= len(chunk)
		if budget < 0 {
			return nil
		}
		return chunk
	}, nil)
	if tree != nil {
		defer tree.Close()
	}
	if budget < 0 {
		return "resource_limit"
	}
	if tree == nil || ctx.Err() != nil {
		return "timeout"
	}
	root := tree.RootNode()
	if root.HasError() {
		return "syntax_error"
	}
	cursor := root.Walk()
	defer cursor.Close()
	return f.walk(ctx, cursor, 0, nil)
}

func kind(n *sitter.Node) string {
	if n == nil {
		return ""
	}
	return n.Kind()
}

func children(n *sitter.Node) iter.Seq[*sitter.Node] {
	return func(yield func(*sitter.Node) bool) {
		if n == nil {
			return
		}
		cursor := n.Walk()
		defer cursor.Close()
		for ok := cursor.GotoFirstChild(); ok; ok = cursor.GotoNextSibling() {
			child := cursor.Node()
			if child.IsNamed() && !child.IsExtra() && !yield(child) {
				return
			}
		}
	}
}

func first(n *sitter.Node) *sitter.Node {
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

func (f *sourceFile) location(n *sitter.Node) *model.Location {
	a, b := n.StartPosition(), n.EndPosition()
	return &model.Location{Path: f.path, StartLine: int(a.Row) + 1, StartColumn: int(a.Column) + 1, EndLine: int(b.Row) + 1, EndColumn: int(b.Column) + 1}
}

type role uint8

const (
	unknown role = iota
	sdkModule
	constructor
	server
	zod
)

type binding struct {
	role    role
	handler *sitter.Node
}

type scope struct {
	function bool
	parent   *scope
	names    map[string]binding
}

func (s *scope) lookup(name string) (binding, bool) {
	for ; s != nil; s = s.parent {
		if b, ok := s.names[name]; ok {
			return b, true
		}
	}
	return binding{}, false
}

func isFunction(n *sitter.Node) bool {
	switch kind(n) {
	case "function_declaration", "function_expression", "arrow_function", "method_definition":
		return true
	}
	return false
}

func (f *sourceFile) walk(ctx context.Context, c *sitter.TreeCursor, depth int, env *scope) string {
	if depth > maxDepth {
		return "depth_exceeded"
	}
	if ctx.Err() != nil {
		return "timeout"
	}
	n := c.Node()
	switch n.Kind() {
	case "program", "statement_block":
		env = &scope{parent: env, names: make(map[string]binding)}
		// Function declarations are hoisted. Reserve lexical variable names here
		// too, so a later local declaration shadows an outer SDK binding.
		for stmt := range children(n) {
			if ctx.Err() != nil {
				return "timeout"
			}
			if stmt.Kind() == "export_statement" {
				stmt = stmt.ChildByFieldName("declaration")
			}
			switch kind(stmt) {
			case "import_statement":
				f.bindImport(stmt, env)
			case "function_declaration":
				env.names[f.text(stmt.ChildByFieldName("name"))] = binding{handler: stmt}
			case "lexical_declaration", "variable_declaration":
				for decl := range children(stmt) {
					f.bindPattern(env, decl.ChildByFieldName("name"), binding{}, 0)
				}
			case "class_declaration":
				env.names[f.text(stmt.ChildByFieldName("name"))] = binding{}
			}
		}
	case "variable_declarator":
		value := n.ChildByFieldName("value")
		f.bindPattern(env, n.ChildByFieldName("name"), f.value(value, env), 0)
	case "assignment_expression", "augmented_assignment_expression":
		left := n.ChildByFieldName("left")
		if kind(left) == "identifier" {
			name := f.text(left)
			value := binding{}
			if n.Kind() == "assignment_expression" {
				value = f.value(n.ChildByFieldName("right"), env)
			}
			for s := env; s != nil; s = s.parent {
				// A write in a function affects subsequent uses there. Visiting
				// its declaration does not execute that write in the outer scope.
				if _, declared := s.names[name]; declared || s.function {
					s.names[name] = value
					break
				}
			}
		}
	case "call_expression":
		fn := n.ChildByFieldName("function")
		if kind(fn) == "member_expression" && kind(n.ChildByFieldName("arguments")) == "arguments" {
			method := f.text(fn.ChildByFieldName("property"))
			if (method == "registerTool" || method == "tool") && f.value(fn.ChildByFieldName("object"), env).role == server {
				f.register(n, method, env)
			}
		}
	default:
		if isFunction(n) || n.Kind() == "catch_clause" {
			env = &scope{parent: env, names: make(map[string]binding), function: isFunction(n)}
			if n.Kind() == "function_expression" {
				f.bindPattern(env, n.ChildByFieldName("name"), binding{handler: n}, 0)
			}
			for param := range children(n.ChildByFieldName("parameters")) {
				f.bindPattern(env, param, binding{}, 0)
			}
			f.bindPattern(env, n.ChildByFieldName("parameter"), binding{}, 0)
		}
	}
	if f.remaining < 0 {
		return "resource_limit"
	}
	if c.GotoFirstChild() {
		for {
			if reason := f.walk(ctx, c, depth+1, env); reason != "" {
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

func moduleRole(name *string) role {
	if name != nil {
		switch *name {
		case "@modelcontextprotocol/sdk/server/mcp", "@modelcontextprotocol/sdk/server/mcp.js":
			return sdkModule
		case "zod", "zod/v3", "zod/v4":
			return zod
		}
	}
	return unknown
}

func member(module role, name string) binding {
	switch {
	case module == sdkModule && name == "McpServer":
		return binding{role: constructor}
	case module == zod && name == "z":
		return binding{role: zod}
	default:
		return binding{}
	}
}

func hasTypeModifier(n *sitter.Node) bool {
	cursor := n.Walk()
	defer cursor.Close()
	for ok := cursor.GotoFirstChild(); ok; ok = cursor.GotoNextSibling() {
		child := cursor.Node()
		if child.Kind() == "type" && !child.IsNamed() {
			return true
		}
	}
	return false
}

func (f *sourceFile) bindImport(n *sitter.Node, env *scope) {
	if hasTypeModifier(n) {
		return
	}
	module := moduleRole(f.literal(n.ChildByFieldName("source")))
	clause := first(n)
	if kind(clause) != "import_clause" {
		return
	}
	for item := range children(clause) {
		switch item.Kind() {
		case "identifier":
			b := binding{}
			if module == zod {
				b.role = zod
			}
			env.names[f.text(item)] = b
		case "namespace_import":
			env.names[f.text(first(item))] = binding{role: module}
		case "named_imports":
			for spec := range children(item) {
				if hasTypeModifier(spec) {
					continue
				}
				name := spec.ChildByFieldName("name")
				local := spec.ChildByFieldName("alias")
				if local == nil {
					local = name
				}
				env.names[f.text(local)] = member(module, f.text(name))
			}
		}
	}
}

// Bind only actual names, never identifiers used in defaults or type annotations.
func (f *sourceFile) bindPattern(env *scope, n *sitter.Node, b binding, depth int) {
	if n == nil || depth > maxDepth {
		return
	}
	switch n.Kind() {
	case "identifier", "shorthand_property_identifier_pattern":
		env.names[f.text(n)] = b
	case "required_parameter", "optional_parameter":
		f.bindPattern(env, n.ChildByFieldName("pattern"), b, depth+1)
	case "assignment_pattern", "object_assignment_pattern":
		f.bindPattern(env, n.ChildByFieldName("left"), binding{}, depth+1)
	case "rest_pattern":
		f.bindPattern(env, first(n), binding{}, depth+1)
	case "array_pattern", "object_pattern":
		for field := range children(n) {
			target, key := field, field
			if field.Kind() == "pair_pattern" {
				target, key = field.ChildByFieldName("value"), field.ChildByFieldName("key")
			}
			var fieldBinding binding
			if kind(key) == "property_identifier" || kind(key) == "shorthand_property_identifier_pattern" {
				fieldBinding = member(b.role, f.text(key))
			}
			f.bindPattern(env, target, fieldBinding, depth+1)
		}
	}
}

// A bounded expression lookup recognizes SDK/Zod imports, constructors and
// local function values without evaluating arbitrary calls or member chains.
func (f *sourceFile) value(n *sitter.Node, env *scope) binding {
	switch kind(n) {
	case "new_expression":
		if f.reference(n.ChildByFieldName("constructor"), env).role == constructor {
			return binding{role: server}
		}
	case "function_expression", "arrow_function":
		return binding{handler: n}
	default:
		return f.reference(n, env)
	}
	return binding{}
}

func (f *sourceFile) reference(n *sitter.Node, env *scope) binding {
	if kind(n) == "member_expression" {
		obj := f.base(n.ChildByFieldName("object"), env)
		return member(obj.role, f.text(n.ChildByFieldName("property")))
	}
	return f.base(n, env)
}

func (f *sourceFile) base(n *sitter.Node, env *scope) binding {
	switch kind(n) {
	case "identifier":
		b, _ := env.lookup(f.text(n))
		return b
	case "call_expression":
		fn := n.ChildByFieldName("function")
		if kind(fn) == "identifier" && f.text(fn) == "require" {
			if _, shadowed := env.lookup("require"); !shadowed {
				args := n.ChildByFieldName("arguments")
				var arg *sitter.Node
				for child := range children(args) {
					if arg != nil {
						return binding{}
					}
					arg = child
				}
				return binding{role: moduleRole(f.literal(arg))}
			}
		}
	}
	return binding{}
}

func (f *sourceFile) gap(tool *model.ToolFact, reason string) {
	f.remaining -= 64 + len(f.path)
	f.result.UnresolvedRegistrations = append(f.result.UnresolvedRegistrations, model.UnresolvedRegistration{Path: f.path, Line: tool.DeclarationLocation.StartLine, Reason: reason})
}

func (f *sourceFile) description(tool *model.ToolFact, field string, n *sitter.Node, opaque bool) (*string, bool) {
	value := f.literal(n)
	if value == nil && (opaque || n != nil) {
		f.remaining -= 64 + len(tool.ToolID) + len(field)
		f.result.UnresolvedDescriptions = append(f.result.UnresolvedDescriptions, model.UnresolvedDescription{ToolID: tool.ToolID, Field: field})
		return nil, false
	}
	return value, true
}

func (f *sourceFile) register(n *sitter.Node, method string, env *scope) {
	// At most five arguments belong to any official overload.
	var args []*sitter.Node
	for arg := range children(n.ChildByFieldName("arguments")) {
		args = append(args, arg)
		if len(args) > 5 {
			break
		}
	}
	var name *string
	if len(args) > 0 {
		name = f.literal(args[0])
	}
	site := f.location(n)
	tool := model.ToolFact{DeclarationLocation: site, SourceLocation: site, DescriptionResolved: true}
	ordinal := 0
	if name != nil {
		tool.Name = *name
		f.counts[*name]++
		ordinal = f.counts[*name]
	} else {
		f.unnamed++
		ordinal = f.unnamed
		f.gap(&tool, "computed_name")
	}
	tool.ToolID = model.ToolIDForLanguage(f.lang, f.path, name, ordinal)
	f.remaining -= 256 + len(tool.ToolID)
	if len(args) < 2 || len(args) > 5 || slices.ContainsFunc(args, func(a *sitter.Node) bool { return a.Kind() == "spread_element" }) {
		f.ambiguous(&tool, true)
	} else {
		handler := f.value(args[len(args)-1], env).handler
		if handler == nil {
			f.gap(&tool, "unresolved_handler")
		} else {
			tool.SourceLocation = f.location(handler)
		}
		switch {
		case method == "tool":
			f.overload(&tool, args[1:len(args)-1], env)
		case len(args) == 3:
			config := f.object(args[1])
			tool.DeclaredDescription, tool.DescriptionResolved = f.description(&tool, "description", config.values["description"], !config.complete)
			title, ok := f.description(&tool, "title", config.values["title"], !config.complete)
			tool.DeclaredTitle, tool.TitleOpaque = title, !ok
			f.annotations(&tool, config.values["annotations"], !config.complete)
			f.schema(&tool, config.values["inputSchema"], env)
		default:
			f.ambiguous(&tool, true)
		}
	}
	f.result.Tools = append(f.result.Tools, tool)
}
