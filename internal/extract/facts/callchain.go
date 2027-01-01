// Bounded propagation over source-ordered, CST-free function summaries.
package facts

import (
	"cmp"
	"context"
	"slices"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

const (
	maxCallDepth = 4
	maxCallEdges = 64
)

// Slot identifies a one-based formal position and, for objects, one literal field.
type Slot struct {
	Request  bool // low-level MCP request.arguments or URI access
	Position int
	Field    string
}

type Formal struct {
	NoPositional, NoKeyword bool // both set for unsupported variadic bindings
	Name                    string
	Span                    model.Location
}

type FunctionSummary struct {
	Path, Class, Name string
	Params            []Formal
	Edges             []CallEdge // lexical order
	Sinks             []FunctionSink
}

// URLGuard distinguishes caller-side SSRF URL guards.
type URLGuard uint8

const (
	URLGuardNone      URLGuard = iota
	URLGuardIP                 // Private-IP / DNS guard: blocks ssrf-url, preserves redirect evaluation on the callee.
	URLGuardAllowlist          // Literal hostname allowlist: blocks both ssrf-url and ssrf-redirect-bypass.
)

type FunctionSink struct {
	Match           opengrep.SinkMatch
	Input           Slot
	FollowsRedirect bool // For ssrf-url sinks: whether the underlying HTTP client call follows redirects.
	// Contract holds structural proofs that depend on a caller argument.
	// Empty for sinks whose provenance is proven inside their own function.
	Contract []ContractRequirement
}

// ContractRequirement records a closed structural proof required from a
// one-hop caller argument bound to Slot.
type ContractRequirement struct {
	Slot              Slot
	ReadOnlyArgv      bool
	ReadOnlyOsascript bool
	LocalPath         bool
}

// ContractArg records structural facts about a caller argument expression.
type ContractArg struct {
	Position          int
	Keyword           string
	ReadOnlyArgv      bool
	ReadOnlyOsascript bool
	LocalPath         bool
}

type CallEdge struct {
	Local               *FunctionSummary
	File, Class, Export string
	Static              bool   // true when calling Class.method directly (not on an instance)
	LimitModule         string // language-specific module identifier for analysis_limits
	Span                model.Location
	Args                []Forward
	ContractArgs        []ContractArg
}

type Forward struct {
	From, To Slot
	Keyword  string   // Python keyword in place of To.Position
	URLGuard URLGuard // Strongest rejecting/enclosing URL guard passed by this argument in the caller.
}

// Surface describes just the registered inputs. EntryParam rejects context and
// dispatch selectors even when they share a name with a public parameter.
type Surface struct {
	ID, ToolID, Name string
	Location         model.Location
	Branch           *model.Location
	// ResourceURI marks a low-level read-resource branch whose public input
	// is the uri parameter rather than the branch's request arguments.
	ResourceURI bool
	EntryParam  func(Slot) string
}

func Encloses(outer, inner model.Location) bool {
	return outer.Path == inner.Path &&
		cmp.Or(cmp.Compare(outer.StartLine, inner.StartLine), cmp.Compare(outer.StartColumn, inner.StartColumn)) <= 0 &&
		cmp.Or(cmp.Compare(inner.EndLine, outer.EndLine), cmp.Compare(inner.EndColumn, outer.EndColumn)) <= 0
}

type chainStep struct {
	fn  *FunctionSummary
	via *CallEdge
}

type matchKey struct {
	rule, reason, param string
	span                model.Location
	readOnlySafe        bool
	nonDestructive      bool
	idempotentInit      bool
	unreachableNetwork  bool
}

type traversal struct {
	ctx     context.Context
	surface Surface
	resolve func(file, class, export string, static bool) *FunctionSummary
	result  *Result
	budget  *int
	seen    map[matchKey]bool
	limits  map[string]bool
	edges   int
}

// Propagate joins direct resource sinks and reachable helper sinks. The
// language extractors handle direct tool matches and their coverage gaps.
func Propagate(ctx context.Context, entry *FunctionSummary, s Surface, resolve func(string, string, string, bool) *FunctionSummary, result *Result, budget *int) {
	if entry == nil {
		return
	}
	t := traversal{ctx: ctx, surface: s, resolve: resolve, result: result, budget: budget, seen: make(map[matchKey]bool), limits: make(map[string]bool)}
	stack := []chainStep{{fn: entry}}
	if s.ToolID == "" {
		for _, sink := range entry.Sinks {
			*budget -= 8
			if *budget < 0 || ctx.Err() != nil {
				return
			}
			if s.Branch == nil || Encloses(*s.Branch, sink.Match.CallSpan) {
				t.emit(stack, sink)
			}
		}
	}
	t.walk(stack)
}

func (t *traversal) limit(module string) {
	if module == "" || t.limits[module] {
		return
	}
	t.limits[module] = true
	*t.budget -= 32 + len(module) + len(t.surface.ID)
	t.result.CrossFileHelperCalls = append(t.result.CrossFileHelperCalls, model.HelperCall{ToolID: t.surface.ID, CalleeModule: module})
}

func (t *traversal) walk(stack []chainStep) {
	fn := stack[len(stack)-1].fn
	edges := fn.Edges
	var branch *model.Location
	if len(stack) == 1 && t.surface.Branch != nil {
		branch = t.surface.Branch
		start, _ := slices.BinarySearchFunc(edges, *branch, func(e CallEdge, loc model.Location) int {
			return cmp.Or(cmp.Compare(e.Span.StartLine, loc.StartLine), cmp.Compare(e.Span.StartColumn, loc.StartColumn))
		})
		edges = edges[start:]
	}
	for i := range edges {
		e := &edges[i]
		*t.budget -= 1
		if *t.budget < 0 || t.ctx.Err() != nil {
			break
		}
		if branch != nil && !Encloses(*branch, e.Span) {
			break
		}
		module := cmp.Or(e.File, e.LimitModule, fn.Path)
		if t.edges >= maxCallEdges {
			t.limit(module)
			break
		}
		t.edges++
		if len(stack) > maxCallDepth {
			t.limit(module)
			continue
		}
		target := e.Local
		if target == nil && e.File != "" {
			target = t.resolve(e.File, e.Class, e.Export, e.Static)
		}
		if target == nil {
			t.limit(module)
			continue
		}
		if slices.ContainsFunc(stack, func(s chainStep) bool { return s.fn == target }) {
			continue
		}
		stack = append(stack, chainStep{target, e})
		for _, sink := range target.Sinks {
			*t.budget -= 8
			if *t.budget < 0 || t.ctx.Err() != nil {
				return
			}
			t.emit(stack, sink)
		}
		t.walk(stack)
		stack = stack[:len(stack)-1]
		// Retain existing informational records for imported helpers for
		// which we still have no attributable sink evidence.
		if len(stack) == 1 && len(target.Sinks) == 0 && len(target.Edges) == 0 && e.LimitModule != "" {
			t.limit(module)
		}
	}
}

func (t *traversal) emit(stack []chainStep, sink FunctionSink) {
	m := sink.Match
	if len(sink.Contract) > 0 && len(stack) == 2 {
		for _, callee := range stack[1:] {
			if callee.via != nil && contractArgSatisfied(sink.Contract, callee.fn, callee.via) {
				for _, req := range sink.Contract {
					if req.ReadOnlyArgv || req.ReadOnlyOsascript {
						m.ContractReadOnlySafe = true
						m.ContractNonDestructive = true
					}
					if req.LocalPath {
						m.ContractUnreachableNetwork = true
					}
				}
			}
		}
	}
	var slots [maxCallDepth + 1]Slot
	input := sink.Input
	taint := m.IsTaintRule()
	var urlGuard URLGuard
	if taint {
		for i := len(stack) - 1; i > 0; i-- {
			step := stack[i]
			if input.Position < 1 || input.Position > len(step.fn.Params) {
				return
			}
			slots[i] = input
			var stepGuard URLGuard
			input, stepGuard = t.callerSlot(step, input, m.RuleID)
			if stepGuard > urlGuard {
				urlGuard = stepGuard
			}
		}
		if input.Position < 1 || input.Position > len(stack[0].fn.Params) {
			return
		}
		switch m.RuleID {
		case "ssrf-redirect-bypass":
			if urlGuard == URLGuardAllowlist {
				return
			}
		case "ssrf-url":
			switch urlGuard {
			case URLGuardAllowlist:
				return
			case URLGuardIP:
				if !sink.FollowsRedirect {
					return
				}
				m.RuleID = "ssrf-redirect-bypass"
			}
		}
		param := t.surface.EntryParam(input)
		if param == "" {
			return
		}
		if len(m.TaintTrace) > 0 {
			// A local helper source or a source on this actual call path is
			// admissible. A trace from another entry cannot establish this hit.
			slots[0] = input
			valid := false
			for i, step := range stack {
				if Encloses(step.fn.Params[slots[i].Position-1].Span, m.TaintTrace[0]) {
					valid = true
					break
				}
			}
			if !valid {
				return
			}
		}
		m.TaintedParameter = param
	}
	key := matchKey{m.RuleID, m.GuardReason, m.TaintedParameter, m.Span,
		m.ContractReadOnlySafe, m.ContractNonDestructive, m.ContractIdempotentInit, m.ContractUnreachableNetwork}
	if t.seen[key] {
		return
	}
	t.seen[key] = true
	name := cmp.Or(stack[0].fn.Name, t.surface.Name)
	*t.budget -= 256 + len(name) + len(m.TaintedParameter) + len(t.surface.ID) + len(m.NormalizedCallee)
	if *t.budget < 0 {
		return
	}
	if len(stack) > 1 {
		m.CallChain = []string{name + "(" + m.TaintedParameter + ")"}
		for i, step := range stack[1:] {
			label := ""
			if taint {
				slot := slots[i+1]
				label = cmp.Or(slot.Field, step.fn.Params[slot.Position-1].Name)
			}
			helper := cmp.Or(step.fn.Name, step.via.Export, "<anonymous>")
			if step.via.Class != "" && step.fn.Class != "" {
				helper = step.fn.Class + "." + helper
			}
			*t.budget -= 32 + len(step.fn.Path) + len(helper) + len(label)
			if *t.budget < 0 {
				return
			}
			m.CallChain = append(m.CallChain, step.fn.Path+":"+helper+"("+label+")")
		}
		m.CallChain = append(m.CallChain, cmp.Or(m.NormalizedCallee, m.RuleID))
	}
	m.ToolID, m.SurfaceID, m.HandlerSpan = t.surface.ToolID, t.surface.ID, t.surface.Location
	t.result.Matches = append(t.result.Matches, m)
}

func contractArgSatisfied(requirements []ContractRequirement, target *FunctionSummary, via *CallEdge) bool {
	if target == nil || via == nil {
		return false
	}
	for _, req := range requirements {
		if req.Slot.Position < 1 || req.Slot.Position > len(target.Params) {
			return false
		}
		formal := target.Params[req.Slot.Position-1]
		matched := 0
		var arg ContractArg
		for _, candidate := range via.ContractArgs {
			if candidate.Keyword != "" {
				if formal.NoKeyword || candidate.Keyword != formal.Name {
					continue
				}
			} else if formal.NoPositional || candidate.Position != req.Slot.Position {
				continue
			}
			matched++
			arg = candidate
		}
		if matched != 1 {
			return false
		}
		if req.ReadOnlyArgv && !arg.ReadOnlyArgv {
			return false
		}
		if req.ReadOnlyOsascript && !arg.ReadOnlyOsascript {
			return false
		}
		if req.LocalPath && !arg.LocalPath {
			return false
		}
	}
	return true
}

func (t *traversal) callerSlot(step chainStep, input Slot, ruleID string) (Slot, URLGuard) {
	var from Slot
	var guard URLGuard
	formal := step.fn.Params[input.Position-1]
	for _, arg := range step.via.Args {
		*t.budget -= 1
		if *t.budget < 0 {
			return Slot{}, URLGuardNone
		}
		if arg.Keyword != "" {
			if formal.NoKeyword || arg.Keyword != formal.Name {
				continue
			}
		} else if formal.NoPositional || arg.To.Position != input.Position {
			continue
		}
		value := arg.From
		if arg.To.Field != input.Field {
			if arg.To.Field != "" || value.Field != "" {
				continue
			}
			value.Field = input.Field
		}
		if from.Position != 0 {
			return Slot{}, URLGuardNone
		}
		from = value
		if (ruleID == "ssrf-url" || ruleID == "ssrf-redirect-bypass") && value.Field == arg.From.Field {
			guard = arg.URLGuard
		}
	}
	return from, guard
}
