package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/Timatoot/telltale/internal/model"
)

// RenderJSON builds a presentation copy. Keep the original bytes, spans and
// ordering available for identity, evidence correlation and other reporters.
func RenderJSON(input *model.ScanReport, canary string) ([]byte, error) {
	return RenderJSONWithSecrets(input, RedactionSecrets{Canary: canary})
}

func RenderJSONWithSecrets(input *model.ScanReport, secrets RedactionSecrets) ([]byte, error) {
	p := presentation{scrub: secrets.redactor()}
	r, err := p.report(input)
	if err != nil {
		return nil, err
	}
	return marshalReport(r, secrets)
}

func marshalReport(r any, secrets RedactionSecrets) ([]byte, error) {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("serialize report: %w", err)
	}
	return guardedOutput(append(data, '\n'), secrets, func(value string) string {
		// Marshaling a string cannot fail. Strip the surrounding quotes.
		quoted, _ := json.Marshal(value)
		return string(quoted[1 : len(quoted)-1])
	})
}

// report returns an owned, sanitized and deterministically sorted presentation.
func (p *presentation) report(input *model.ScanReport) (*model.ScanReport, error) {
	if input == nil || input.SchemaVersion != model.SchemaVersion {
		return nil, errors.New("expected a schema " + model.SchemaVersion + " report")
	}
	if code := input.Summary.AnalysisExitCode; code != 0 && code != 1 && code != 3 {
		return nil, errors.New("invalid analysis exit code")
	}
	if input.Target.Mode != "static" && input.Target.Mode != "verify" && input.Target.Mode != "probe" && input.Target.Mode != "eval" {
		return nil, errors.New("invalid target mode")
	}
	r := *input
	p.probeMode = r.Target.Mode == "probe"
	r.Tool.Name = p.ident(r.Tool.Name)
	r.Tool.Version = p.ident(r.Tool.Version)
	r.Tool.OpengrepVersion = p.ident(r.Tool.OpengrepVersion)
	r.Tool.RuntimeBackend = p.ident(r.Tool.RuntimeBackend)
	r.Tool.RuntimeVersion = p.optionalIdent(r.Tool.RuntimeVersion)
	r.Target.RepoName = strings.ToValidUTF8(r.Target.RepoName, "�")
	if r.Target.RepoName != "" || r.Target.Mode != "probe" {
		if !fs.ValidPath(r.Target.RepoName) || strings.Contains(r.Target.RepoName, "/") || windowsAbsolute(r.Target.RepoName) {
			return nil, errors.New("expected a repository basename")
		}
	}
	r.Target.RepoName = p.ident(r.Target.RepoName)
	r.Target.Endpoint = p.text(r.Target.Endpoint)
	if r.Target.Mode == "probe" && r.Target.Endpoint == "" {
		return nil, errors.New("expected a probe target endpoint")
	}
	r.Target.ProtocolEra = model.ProtocolEra(p.ident(string(r.Target.ProtocolEra)))
	r.Target.Languages = make([]string, 0, len(input.Target.Languages))
	for _, lang := range input.Target.Languages {
		switch lang {
		case model.LangPython, model.LangTypeScript, model.LangJavaScript:
			r.Target.Languages = append(r.Target.Languages, lang)
		default:
			return nil, errors.New("expected a canonical target language")
		}
	}
	if r.Target.Image != nil {
		img := *r.Target.Image
		img.Ref = p.ident(img.Ref)
		// The image digest and finding fingerprints are generated identifiers.
		r.Target.Image = &img
	}
	r.Coverage = p.coverage(r.Coverage, r.Target.Mode)
	r.Inventory = project(r.Inventory, p.tool)
	r.Resources = project(r.Resources, p.resource)
	if len(r.Prompts) > 0 {
		r.Prompts = project(r.Prompts, p.prompt)
	} else {
		r.Prompts = nil
	}
	r.Transports = project(r.Transports, p.transport)
	if len(r.ServerInstructions) > 0 {
		r.ServerInstructions = project(r.ServerInstructions, p.instruction)
	} else {
		r.ServerInstructions = nil
	}
	r.Findings = project(r.Findings, p.finding)
	if len(r.UnattributedLeads) > 0 {
		r.UnattributedLeads = project(r.UnattributedLeads, p.lead)
	} else {
		r.UnattributedLeads = nil
	}
	if len(r.ChainCandidates) > 0 {
		r.ChainCandidates = project(r.ChainCandidates, p.chainCandidate)
	} else {
		r.ChainCandidates = nil
	}
	if r.Target.Mode == "eval" && r.EvalSummary != nil {
		r.EvalSummary = p.evalSummary(*r.EvalSummary)
	} else {
		r.EvalSummary = nil
	}
	if p.err != nil {
		return nil, p.err
	}
	r.Summary.CountsBySeverity = counts(r.Summary.CountsBySeverity)
	r.Summary.CountsByStaticStatus = counts(r.Summary.CountsByStaticStatus)
	r.Summary.CountsByDynamicStatus = counts(r.Summary.CountsByDynamicStatus)
	r.Sort()
	return &r, nil
}

func counts[K comparable](m map[K]int) map[K]int {
	if m == nil {
		return map[K]int{}
	}
	return m
}

// project always allocates an owned JSON array, including for an empty input.
func project[T any](items []T, transform func(T) T) []T {
	out := make([]T, len(items))
	for i, item := range items {
		out[i] = transform(item)
	}
	return out
}

type presentation struct {
	scrub      *strings.Replacer
	singleLine bool
	probeMode  bool
	err        error
}

func (p *presentation) text(s string) string { return sanitize(s, p.scrub, maxFieldBytes, true, false) }
func (p *presentation) ident(s string) string {
	return sanitize(s, p.scrub, maxFieldBytes, false, false)
}
func (p *presentation) optionalIdent(s *string) *string {
	if s == nil {
		return nil
	}
	clean := p.ident(*s)
	return &clean
}
func (p *presentation) multiline(s string) string {
	return p.prose(s, maxFieldBytes)
}
func (p *presentation) prose(s string, limit int) string {
	return sanitize(s, p.scrub, limit, true, !p.singleLine)
}
func (p *presentation) optionalMultiline(s *string) *string {
	if s == nil {
		return nil
	}
	clean := p.multiline(*s)
	return &clean
}

func windowsAbsolute(s string) bool {
	if strings.HasPrefix(s, `\\`) {
		return true
	}
	if len(s) < 3 || s[1] != ':' {
		return false
	}
	drive := (s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')
	return drive && (s[2] == '/' || s[2] == '\\')
}

func (p *presentation) path(s string) string {
	s = strings.ToValidUTF8(filepath.ToSlash(s), "�")
	if !fs.ValidPath(s) || s == "." || windowsAbsolute(s) {
		p.err = errors.New("expected a repository-relative file path")
		return ""
	}
	return p.ident(s)
}

func (p *presentation) id(id string) string {
	if p.probeMode {
		return p.ident(id)
	}
	if prefix, body, ok := strings.Cut(id, ":"); ok {
		switch prefix {
		case "res", "transport", "prompt":
			return p.staticSurfaceID(prefix, body)
		case "instr":
			return p.staticInstructionID(body)
		case "sampling":
			return p.staticSamplingID(body)
		case "live-res":
			return "live-res:" + sanitize(body, p.scrub, maxFieldBytes-len("live-res:"), true, false)
		case "live-prompt":
			return "live-prompt:" + sanitize(body, p.scrub, maxFieldBytes-len("live-prompt:"), true, false)
		case "live-instr":
			return "live-instr:" + sanitize(body, p.scrub, maxFieldBytes-len("live-instr:"), true, false)
		case "py", "ts", "js":
			// Legacy tool IDs permit raw colons in both filenames and names.
			// The complete source path is checked via the location or coverage.
			if strings.HasPrefix(body, "/") || strings.HasPrefix(body, `\`) ||
				strings.HasPrefix(body, "../") || strings.HasPrefix(body, `..\`) ||
				strings.HasPrefix(body, "..:") || body == ".." || windowsAbsolute(body) {
				p.err = errors.New("expected a repository-relative path in tool ID")
				return ""
			}
		}
	}
	return p.ident(id)
}

func (p *presentation) staticSurfaceID(prefix, body string) string {
	lang, rest, _ := strings.Cut(body, ":")
	encoded, name, ok := strings.Cut(rest, ":")
	headLen := len(prefix) + 1 + len(lang) + 1 + len(encoded) + 1
	if !ok || name == "" || headLen > maxFieldBytes || (lang != "py" && lang != "ts" && lang != "js") ||
		(prefix == "transport" && strings.Contains(name, ":")) {
		p.err = errors.New("invalid static surface ID")
		return ""
	}
	path, canonical := model.DecodeSurfaceIDPath(encoded)
	if !canonical || !fs.ValidPath(strings.ReplaceAll(path, `\`, "/")) || path == "." || windowsAbsolute(path) || windowsAbsolute(rest) {
		p.err = errors.New("expected a repository-relative path in surface ID")
		return ""
	}
	if p.scrub != nil {
		encoded = model.EncodeSurfaceIDPath(p.scrub.Replace(path))
	}
	head := p.ident(prefix + ":" + lang + ":" + encoded + ":")
	return head + sanitize(name, p.scrub, maxFieldBytes-len(head), true, false)
}

func (p *presentation) staticInstructionID(body string) string {
	lang, rest, _ := strings.Cut(body, ":")
	index := strings.LastIndexByte(rest, '#')
	if index < 0 || (lang != "py" && lang != "ts" && lang != "js") {
		p.err = errors.New("invalid static instruction ID")
		return ""
	}
	encoded, ordinal := rest[:index], rest[index+1:]
	headLen := len("instr:") + len(lang) + 1 + len(encoded) + 1 + len(ordinal)
	validOrdinal := ordinal != ""
	for _, r := range ordinal {
		if r < '0' || r > '9' {
			validOrdinal = false
			break
		}
	}
	if !validOrdinal || headLen > maxFieldBytes {
		p.err = errors.New("invalid static instruction ID")
		return ""
	}
	path, canonical := model.DecodeSurfaceIDPath(encoded)
	if !canonical || !fs.ValidPath(strings.ReplaceAll(path, `\`, "/")) || path == "." || windowsAbsolute(path) || windowsAbsolute(rest) {
		p.err = errors.New("expected a repository-relative path in instruction ID")
		return ""
	}
	if p.scrub != nil {
		encoded = model.EncodeSurfaceIDPath(p.scrub.Replace(path))
	}
	return p.ident("instr:"+lang+":"+encoded+"#") + ordinal
}

func (p *presentation) staticSamplingID(body string) string {
	lang, rest, _ := strings.Cut(body, ":")
	index := strings.LastIndexByte(rest, '#')
	if index < 0 || (lang != "py" && lang != "ts" && lang != "js") {
		p.err = errors.New("invalid static sampling surface ID")
		return ""
	}
	encoded, ordinal := rest[:index], rest[index+1:]
	headLen := len("sampling:") + len(lang) + 1 + len(encoded) + 1 + len(ordinal)
	validOrdinal := ordinal != ""
	for _, r := range ordinal {
		if r < '0' || r > '9' {
			validOrdinal = false
			break
		}
	}
	if !validOrdinal || headLen > maxFieldBytes {
		p.err = errors.New("invalid static sampling surface ID")
		return ""
	}
	path, canonical := model.DecodeSurfaceIDPath(encoded)
	if !canonical || !fs.ValidPath(strings.ReplaceAll(path, `\`, "/")) || path == "." || windowsAbsolute(path) || windowsAbsolute(rest) {
		p.err = errors.New("expected a repository-relative path in sampling surface ID")
		return ""
	}
	if p.scrub != nil {
		encoded = model.EncodeSurfaceIDPath(p.scrub.Replace(path))
	}
	return p.ident("sampling:"+lang+":"+encoded+"#") + ordinal
}

func (p *presentation) location(loc *model.Location) *model.Location {
	if loc == nil {
		return nil
	}
	out := *loc
	out.Path = p.path(loc.Path)
	return &out
}
func (p *presentation) coverage(c model.Coverage, mode string) model.Coverage {
	c.FilesSkipped = project(c.FilesSkipped, func(v model.SkippedFile) model.SkippedFile {
		v.Path = p.path(v.Path)
		return v
	})
	c.ParseErrors = project(c.ParseErrors, func(v model.ParseError) model.ParseError {
		// Opengrep, scan-wide Tree-sitter resource limits, and runtime-mode MCP inventory errors can cover the entire scan.
		if v.Path != "" || (v.Engine != string(model.SourceOpengrep) && v.Engine != string(model.SourceTreeSitter) && (v.Engine != "mcp" || (mode != "verify" && mode != "eval"))) {
			v.Path = p.path(v.Path)
		}
		v.Engine = p.ident(v.Engine)
		v.Reason = p.text(v.Reason)
		return v
	})
	c.UnresolvedRegistrations = project(c.UnresolvedRegistrations, func(v model.UnresolvedRegistration) model.UnresolvedRegistration {
		v.Path = p.path(v.Path)
		v.Reason = p.text(v.Reason)
		return v
	})
	c.UnresolvedDescriptions = project(c.UnresolvedDescriptions, func(v model.UnresolvedDescription) model.UnresolvedDescription {
		v.ToolID = p.id(v.ToolID)
		v.Field = p.ident(v.Field)
		return v
	})
	c.AnalysisLimits.CrossFileHelperCalls = project(c.AnalysisLimits.CrossFileHelperCalls, func(v model.HelperCall) model.HelperCall {
		v.ToolID = p.id(v.ToolID)
		v.CalleeModule = p.ident(v.CalleeModule)
		return v
	})
	c.AnalysisLimits.EngineWarnings = project(c.AnalysisLimits.EngineWarnings, func(v model.EngineWarning) model.EngineWarning {
		v.Engine = p.ident(v.Engine)
		v.Kind = p.ident(v.Kind)
		v.RuleID = p.ident(v.RuleID)
		v.Detail = p.text(v.Detail)
		return v
	})
	if mode == "verify" || mode == "eval" {
		var runtime model.RuntimeCoverage
		if c.RuntimeCoverage != nil {
			runtime = *c.RuntimeCoverage
		}
		runtime.StaticOnlyTools = project(runtime.StaticOnlyTools, p.ident)
		runtime.RuntimeOnlyTools = project(runtime.RuntimeOnlyTools, p.ident)
		runtime.AmbiguousJoins = project(runtime.AmbiguousJoins, p.ident)
		c.RuntimeCoverage = &runtime
	} else {
		c.RuntimeCoverage = nil
	}
	return c
}

func (p *presentation) tool(t model.ToolFact) model.ToolFact {
	t.ToolID = p.id(t.ToolID)
	t.Name = p.ident(t.Name)
	t.SourceLocation = p.location(t.SourceLocation)
	t.DeclaredDescription = p.optionalMultiline(t.DeclaredDescription)
	t.LiveDescription = p.optionalMultiline(t.LiveDescription)
	t.Parameters = project(t.Parameters, func(v model.Parameter) model.Parameter {
		v.Name = p.ident(v.Name)
		v.DeclaredType = p.text(v.DeclaredType)
		v.Description = p.optionalMultiline(v.Description)
		return v
	})
	t.InferredSinks = project(t.InferredSinks, p.sink)
	return t
}

func (p *presentation) resource(r model.ResourceFact) model.ResourceFact {
	r.ResourceID = p.id(r.ResourceID)
	r.Name = p.text(r.Name)
	r.URITemplate = p.text(r.URITemplate)
	r.SourceLocation = p.location(r.SourceLocation)
	r.Parameters = project(r.Parameters, p.text)
	r.InferredSinks = project(r.InferredSinks, p.sink)
	return r
}

func (p *presentation) prompt(v model.PromptFact) model.PromptFact {
	v.PromptID = p.id(v.PromptID)
	v.Name = p.ident(v.Name)
	v.SourceLocation = p.location(v.SourceLocation)
	v.DeclaredDescription = p.optionalMultiline(v.DeclaredDescription)
	v.Arguments = project(v.Arguments, func(a model.PromptArgument) model.PromptArgument {
		a.Name = p.ident(a.Name)
		a.Description = p.optionalMultiline(a.Description)
		return a
	})
	v.InferredSinks = project(v.InferredSinks, p.sink)
	return v
}

func (p *presentation) instruction(v model.InstructionFact) model.InstructionFact {
	v.InstructionID = p.id(v.InstructionID)
	v.Location.Path = p.path(v.Location.Path)
	v.Text = p.multiline(v.Text)
	return v
}

func (p *presentation) transport(t model.TransportFact) model.TransportFact {
	t.TransportID = p.id(t.TransportID)
	t.Kind = p.ident(t.Kind)
	t.Location.Path = p.path(t.Location.Path)
	if t.BindHost != nil {
		t.BindHost = new(p.text(*t.BindHost))
	}
	if t.BindHostSource != "" {
		t.BindHostSource = p.ident(t.BindHostSource)
	}
	return t
}

func (p *presentation) sink(v model.Sink) model.Sink {
	v.Span.Path = p.path(v.Span.Path)
	v.Category = p.ident(v.Category)
	v.RuleID = p.ident(v.RuleID)
	v.NormalizedCallee = p.ident(v.NormalizedCallee)
	return v
}

func (p *presentation) finding(f model.Finding) model.Finding {
	f.ToolID = p.id(f.ToolID)
	f.SurfaceID = p.id(f.SurfaceID)
	f.Location = p.location(f.Location)
	f.Title = p.text(f.Title)
	f.Summary = p.multiline(f.Summary)
	f.Remediation = p.multiline(f.Remediation)
	f.Evidence = project(f.Evidence, func(e model.EvidenceItem) model.EvidenceItem {
		e.Kind = model.EvidenceKind(p.ident(string(e.Kind)))
		e.Source = model.EvidenceSource(p.ident(string(e.Source)))
		e.Detail = p.text(e.Detail)
		e.RedactedExcerpt = p.prose(e.RedactedExcerpt, excerptBytes)
		return e
	})
	if f.BehavioralAnomaly != nil {
		anomaly := *f.BehavioralAnomaly
		anomaly.Kind = p.ident(anomaly.Kind)
		anomaly.Summary = p.text(anomaly.Summary)
		anomaly.SamplePayload = p.text(anomaly.SamplePayload)
		anomaly.SourceAttribution = model.SourceAttribution(p.ident(string(anomaly.SourceAttribution)))
		f.BehavioralAnomaly = &anomaly
	}
	f.Mappings.CWE = project(f.Mappings.CWE, p.ident)
	f.Mappings.OWASP = project(f.Mappings.OWASP, p.ident)
	f.Mappings.SpecRefs = project(f.Mappings.SpecRefs, p.ident)
	f.Mappings.CheckID = p.ident(f.Mappings.CheckID)
	f.Era = model.ProtocolEra(p.ident(string(f.Era)))
	f.NormativeLevel = model.NormativeLevel(p.ident(string(f.NormativeLevel)))
	f.DeprecationMilestone = p.ident(f.DeprecationMilestone)
	return f
}

func (p *presentation) lead(l model.UnattributedLead) model.UnattributedLead {
	l.RuleID = p.ident(l.RuleID)
	l.Category = p.ident(l.Category)
	l.Span.Path = p.path(l.Span.Path)
	l.NormalizedCallee = p.text(l.NormalizedCallee)
	l.TaintedParameter = p.text(l.TaintedParameter)
	return l
}

func (p *presentation) chainCandidate(c model.ChainCandidate) model.ChainCandidate {
	c.Kind = p.ident(c.Kind)
	if c.ProducerTools != nil {
		c.ProducerTools = project(c.ProducerTools, p.id)
	}
	c.ConsumerTool = p.id(c.ConsumerTool)
	c.SharedSymbol = p.text(c.SharedSymbol)
	c.LiteralKey = p.text(c.LiteralKey)
	c.SourceParam = p.text(c.SourceParam)
	c.SinkRuleID = p.ident(c.SinkRuleID)
	c.SinkCallee = p.text(c.SinkCallee)
	if c.TrifectaBits != nil {
		c.TrifectaBits = project(c.TrifectaBits, p.ident)
	}
	c.TaintContext = p.text(c.TaintContext)
	return c
}

func (p *presentation) evalSummary(e model.EvalSummary) *model.EvalSummary {
	out := e
	if len(e.DependencyEdges) > 0 {
		out.DependencyEdges = project(e.DependencyEdges, p.evalDependencyEdge)
	} else {
		out.DependencyEdges = nil
	}
	if out.CandidatesSelected == 0 && out.CandidatesAttempted == 0 && out.ConfirmedCount == 0 &&
		out.ExhaustedCount == 0 && out.SkippedCount == 0 && out.TokensUsed == 0 && len(out.DependencyEdges) == 0 {
		return nil
	}
	return &out
}

func (p *presentation) evalDependencyEdge(e model.EvalDependencyEdge) model.EvalDependencyEdge {
	e.ProducerTool = p.id(e.ProducerTool)
	e.ConsumerTool = p.id(e.ConsumerTool)
	e.Reason = p.text(e.Reason)
	e.Source = p.ident(e.Source)
	return e
}
