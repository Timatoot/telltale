// Package model defines telltale's canonical report and finding identities.
package model

import (
	"bytes"
	"cmp"
	"encoding/json"
	"slices"
)

const SchemaVersion = "1.3"

const (
	LangPython     = "python"
	LangTypeScript = "typescript"
	LangJavaScript = "javascript"
)

type ProtocolEra string

const (
	Era20251125  ProtocolEra = "2025-11-25"
	Era20260728  ProtocolEra = "2026-07-28"
	Era2027Draft ProtocolEra = "2027-draft"
)

type NormativeLevel string

const (
	NormativeMUST       NormativeLevel = "MUST"
	NormativeSHOULD     NormativeLevel = "SHOULD"
	NormativeDeprecated NormativeLevel = "Deprecated"
)

type Severity string

const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
	Info     Severity = "info"
)

type Origin string

const (
	OriginStatic  Origin = "static"
	OriginRuntime Origin = "runtime"
)

type Family string

const (
	FamilyPoisoning         Family = "poisoning"
	FamilyContractMismatch  Family = "contract_mismatch"
	FamilyFilesystemEscape  Family = "filesystem_escape"
	FamilyCommandInjection  Family = "command_injection"
	FamilySSRF              Family = "ssrf"
	FamilySQLInjection      Family = "sql_injection"
	FamilyTransportSecurity Family = "transport_security"
	FamilyEnvLeak           Family = "env_leak"
	FamilyHTTPConformance   Family = "http_conformance"
	FamilyAuthSecurity      Family = "auth_security"
	FamilySchemaHygiene     Family = "schema_hygiene"
	FamilySkillSecurity     Family = "skill_security"
	FamilyAppSecurity       Family = "app_security"
	FamilyExtensionSec      Family = "extension_security"
	FamilyToolChain         Family = "tool_chain"
	FamilySamplingSecurity  Family = "sampling_security"
)

type Confidence string

const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

type EvidenceKind string

const (
	EvidenceDeclared EvidenceKind = "declared"
	EvidenceInferred EvidenceKind = "inferred"
	EvidenceObserved EvidenceKind = "observed"
	EvidenceUnknown  EvidenceKind = "unknown"
)

type EvidenceSource string

const (
	SourceTreeSitter     EvidenceSource = "tree-sitter"
	SourceOpengrep       EvidenceSource = "opengrep"
	SourceCallChain      EvidenceSource = "call-chain"
	SourceMCPStdio       EvidenceSource = "mcp-stdio"
	SourceSandboxFS      EvidenceSource = "sandbox-fs"
	SourceCLI            EvidenceSource = "cli"
	SourceRawProbe       EvidenceSource = "raw-probe"
	SourceSchemaLint     EvidenceSource = "schemalint"
	SourceSkillAudit     EvidenceSource = "skillaudit"
	SourceAppAudit       EvidenceSource = "appaudit"
	SourceH2Stdio        EvidenceSource = "h2-stdio"
	SourceSeccomp        EvidenceSource = "seccomp"
	SourceSeccompGraft   EvidenceSource = "seccomp-graft"
	SourceSandboxInotify EvidenceSource = "sandbox-inotify"
	SourceEvalStage2     EvidenceSource = "eval-stage2"
)

type StaticStatus string

const (
	Proven    StaticStatus = "proven"
	Suspected StaticStatus = "suspected"
	None      StaticStatus = "none"
)

type DynamicStatus string

const (
	NotRun        DynamicStatus = "not_run"
	Confirmed     DynamicStatus = "confirmed"
	NotReproduced DynamicStatus = "not_reproduced"
	Inconclusive  DynamicStatus = "inconclusive"
	Skipped       DynamicStatus = "skipped"
	NotApplicable DynamicStatus = "not_applicable"
)

type DynamicReason string

const (
	NoWorkspaceClaim      DynamicReason = "no_workspace_claim"
	ServerCrash           DynamicReason = "server_crash"
	HandshakeFailed       DynamicReason = "handshake_failed"
	ProtocolViolation     DynamicReason = "protocol_violation"
	Timeout               DynamicReason = "timeout"
	ResourceLimit         DynamicReason = "resource_limit"
	UnsupportedSchema     DynamicReason = "unsupported_schema"
	ToolError             DynamicReason = "tool_error"
	ResponseTruncated     DynamicReason = "response_truncated"
	AmbiguousJoin         DynamicReason = "ambiguous_join"
	NoisyWorkspace        DynamicReason = "noisy_workspace"
	BudgetExhausted       DynamicReason = "budget_exhausted"
	ToolNotLive           DynamicReason = "tool_not_live"
	ResourceNotLive       DynamicReason = "resource_not_live"
	DescriptionUnresolved DynamicReason = "description_unresolved"
	SeccompUnavailable    DynamicReason = "seccomp_unavailable"
)

type SourceAttribution string

const (
	AttributionOracle   SourceAttribution = "oracle"
	AttributionEchoOnly SourceAttribution = "echo_only"
	AttributionNone     SourceAttribution = "none"
)

type BehavioralAnomaly struct {
	Kind              string            `json:"kind"` // "silent_adversarial_acceptance"
	Summary           string            `json:"summary"`
	ProbeCount        int               `json:"probe_count"`
	SamplePayload     string            `json:"sample_payload,omitempty"`
	SourceAttribution SourceAttribution `json:"source_attribution"` // "echo_only" | "none"
}

type SkipReason string

const (
	Symlink       SkipReason = "symlink"
	NonRegular    SkipReason = "non_regular"
	SizeCap       SkipReason = "size_cap"
	CountCap      SkipReason = "count_cap"
	TotalCap      SkipReason = "total_cap"
	EngineSkipped SkipReason = "engine_skipped"
)

type ScanReport struct {
	SchemaVersion      string             `json:"schema_version"`
	Tool               Tool               `json:"tool"`
	Target             Target             `json:"target"`
	Coverage           Coverage           `json:"coverage"`
	Inventory          []ToolFact         `json:"inventory"`
	Resources          []ResourceFact     `json:"resources"`
	Prompts            []PromptFact       `json:"prompts,omitempty"`
	Transports         []TransportFact    `json:"transports"`
	ServerInstructions []InstructionFact  `json:"server_instructions,omitempty"`
	Findings           []Finding          `json:"findings"`
	UnattributedLeads  []UnattributedLead `json:"unattributed_leads,omitempty"`
	ChainCandidates    []ChainCandidate   `json:"chain_candidates,omitempty"`
	EvalSummary        *EvalSummary       `json:"eval_summary,omitempty"`
	Summary            Summary            `json:"summary"`
}

type Tool struct {
	Name             string  `json:"name"`
	Version          string  `json:"version"`
	OpengrepVersion  string  `json:"opengrep_version"`
	RuntimeBackend   string  `json:"runtime_backend"`
	RuntimeVersion   *string `json:"runtime_version"`
	InterfileEnabled bool    `json:"interfile_enabled"`
}

type Target struct {
	RepoName    string      `json:"repo_name"`
	Mode        string      `json:"mode"` // "static" | "verify" | "probe"
	Languages   []string    `json:"languages"`
	Image       *Image      `json:"image"`
	Endpoint    string      `json:"endpoint,omitempty"`     // Canonical probe URL (userinfo/query stripped)
	ProtocolEra ProtocolEra `json:"protocol_era,omitempty"` // Negotiated or forced MCP era
}
type Image struct {
	Ref     string `json:"ref"`
	ImageID string `json:"image_id"`
}

type Coverage struct {
	FilesScanned            int                      `json:"files_scanned"`
	FilesSkipped            []SkippedFile            `json:"files_skipped"`
	ParseErrors             []ParseError             `json:"parse_errors"`
	ToolsDiscovered         int                      `json:"tools_discovered"`
	ResourcesDiscovered     int                      `json:"resources_discovered"`
	PromptsDiscovered       int                      `json:"prompts_discovered,omitempty"`
	TransportsDiscovered    int                      `json:"transports_discovered"`
	UnresolvedRegistrations []UnresolvedRegistration `json:"unresolved_registrations"`
	UnresolvedDescriptions  []UnresolvedDescription  `json:"unresolved_descriptions"`
	*RuntimeCoverage
	AnalysisLimits AnalysisLimits `json:"analysis_limits"`
}
type RuntimeCoverage struct {
	StaticOnlyTools  []string `json:"static_only_tools"`
	RuntimeOnlyTools []string `json:"runtime_only_tools"`
	AmbiguousJoins   []string `json:"ambiguous_joins"`
}
type SkippedFile struct {
	Path   string     `json:"path"`
	Reason SkipReason `json:"reason"`
}
type ParseError struct {
	Path   string `json:"path"`
	Engine string `json:"engine"`
	Reason string `json:"reason"`
}
type UnresolvedRegistration struct {
	Path   string `json:"path"`
	Line   int    `json:"line"`
	Reason string `json:"reason"`
}
type UnresolvedDescription struct {
	ToolID string `json:"tool_id"`
	Field  string `json:"field"`
}
type AnalysisLimits struct {
	CrossFileHelperCalls []HelperCall    `json:"cross_file_helper_calls"`
	EngineWarnings       []EngineWarning `json:"engine_warnings,omitempty"`
}

// EngineWarning is an informational, path-free analysis diagnostic. Kind is
// one of "interfile_depth_limit", "interfile_graph_excluded",
// "semgrep_warning", or "seccomp_unavailable".
type EngineWarning struct {
	Engine string `json:"engine"`
	Kind   string `json:"kind"`
	RuleID string `json:"rule_id,omitempty"`
	Detail string `json:"detail"`
}
type HelperCall struct {
	ToolID       string `json:"tool_id"`
	CalleeModule string `json:"callee_module"`
}

type Location struct {
	Path        string `json:"path"`
	StartLine   int    `json:"start_line"`
	StartColumn int    `json:"start_column"`
	EndLine     int    `json:"end_line"`
	EndColumn   int    `json:"end_column"`
}

// MetadataLocation identifies the declaration in a low-level listing whose
// dispatch branch is recorded separately in SourceLocation.
func (t ToolFact) MetadataLocation() *Location {
	if t.DeclarationLocation != nil {
		return t.DeclarationLocation
	}
	return t.SourceLocation
}

type ToolFact struct {
	DeclarationLocation   *Location   `json:"-"`
	ParametersIncomplete  bool        `json:"-"`
	DeclaredTitle         *string     `json:"-"`
	TitleOpaque           bool        `json:"-"`
	AnnotationTitleOpaque bool        `json:"-"`
	ToolID                string      `json:"tool_id"`
	Name                  string      `json:"name"`
	SourceLocation        *Location   `json:"source_location"`
	DeclaredDescription   *string     `json:"declared_description"`
	DescriptionResolved   bool        `json:"description_resolved"`
	LiveDescription       *string     `json:"live_description"`
	Parameters            []Parameter `json:"parameters"`
	Annotations           Annotations `json:"annotations"`
	InferredSinks         []Sink      `json:"inferred_sinks"`
	// RawInputSchema holds a bounded, explicitly declared JSON Schema literal
	// for offline schema hygiene linting. It is never serialized in reports.
	RawInputSchema json.RawMessage `json:"-"`
	// RawOutputSchema holds a bounded, explicitly declared output JSON Schema
	// literal for offline schema hygiene linting. It is never serialized.
	RawOutputSchema json.RawMessage `json:"-"`
	// DescriptionVisibleNUL records that a resolved U+0000 in the declared
	// Python docstring came from a visible source escape such as \x00.
	DescriptionVisibleNUL bool `json:"-"`
	// ServerID groups tools extracted into the same MCP server instance for
	// intra-server chain analysis. It is never serialized.
	ServerID string `json:"-"`
}
type Parameter struct {
	// DeclaredType is still available for reporting if validation can change the type.
	TypeUncertain       bool    `json:"-"`
	Name                string  `json:"name"`
	DeclaredType        string  `json:"declared_type"`
	Description         *string `json:"description"`
	DescriptionResolved bool    `json:"description_resolved"`
}

type ResourceFact struct {
	ParameterTypes map[string]string `json:"-"`
	ResourceID     string            `json:"resource_id"`
	Name           string            `json:"name"`
	URITemplate    string            `json:"uri_template"`
	SourceLocation *Location         `json:"source_location"`
	Parameters     []string          `json:"parameters"`
	InferredSinks  []Sink            `json:"inferred_sinks"`
}

type PromptArgument struct {
	Name                string  `json:"name"`
	Required            bool    `json:"required,omitempty"`
	Description         *string `json:"description"`
	DescriptionResolved bool    `json:"description_resolved"`
}

type PromptFact struct {
	DeclarationLocation *Location        `json:"-"`
	DeclaredTitle       *string          `json:"-"`
	TemplateLiterals    []string         `json:"-"` // Bounded static return/template literals for EvalPoisonText
	PromptID            string           `json:"prompt_id"`
	Name                string           `json:"name"`
	SourceLocation      *Location        `json:"source_location"`
	DeclaredDescription *string          `json:"declared_description"`
	DescriptionResolved bool             `json:"description_resolved"`
	Arguments           []PromptArgument `json:"arguments"`
	InferredSinks       []Sink           `json:"inferred_sinks"`
}

type InstructionFact struct {
	InstructionID string   `json:"instruction_id"`
	Location      Location `json:"location"`
	Text          string   `json:"text"`
	Resolved      bool     `json:"resolved"`
}

// KindWebSocket identifies statically extracted WebSocket MCP transports.
const KindWebSocket = "websocket"

type TransportFact struct {
	// An explicit nonliteral bind is unknown, distinct from an omitted host.
	BindHostUnresolved           bool     `json:"-"`
	DNSRebindingDisabledExplicit bool     `json:"-"`
	WildcardAllowedHosts         bool     `json:"-"`
	UnmountedHelper              bool     `json:"-"`
	WeakSessionIDGenerator       bool     `json:"-"`
	TransportID                  string   `json:"transport_id"`
	Kind                         string   `json:"kind"`
	Location                     Location `json:"location"`
	BindHost                     *string  `json:"bind_host"`
	BindHostSource               string   `json:"bind_host_source,omitempty"`
	AuthDetected                 bool     `json:"auth_detected"`
	DNSRebindingProtected        bool     `json:"dns_rebinding_protected"`
	ExplicitHostOrigin           bool     `json:"-"`
	WildcardCORS                 bool     `json:"wildcard_cors"`
	ReflectedCORS                bool     `json:"reflected_cors,omitempty"`
	CredentialsCORS              bool     `json:"credentials_cors,omitempty"`
	SharedServerInstance         bool     `json:"shared_server_instance,omitempty"`
	SharedTransportInstance      bool     `json:"shared_transport_instance,omitempty"`
}

// SamplingIssue carries a static Tree-sitter sampling configuration finding
// from extraction to rule evaluation without exposing an internal JSON schema.
type SamplingIssue struct {
	Lang      string
	RuleID    string
	Trigger   string
	Location  Location
	SurfaceID string
	Detail    string
	Excerpt   string
}

// OAuthIssue carries a static Tree-sitter OAuth configuration or metadata finding
// from extraction to rule evaluation without exposing an internal JSON schema.
type OAuthIssue struct {
	Lang     string
	RuleID   string
	Trigger  string
	Location Location
	Detail   string
	Excerpt  string
	// RequiresOAuthScope marks issues that remain gated behind the
	// three-trigger MCP OAuth scope guard rather than any HTTP/SSE transport.
	RequiresOAuthScope bool
}
type Annotations struct {
	Title           *string `json:"-"`
	ReadOnlyHint    *bool   `json:"read_only_hint"`
	DestructiveHint *bool   `json:"destructive_hint"`
	OpenWorldHint   *bool   `json:"open_world_hint"`
	IdempotentHint  *bool   `json:"-"`
}
type Sink struct {
	Category         string   `json:"category"`
	RuleID           string   `json:"rule_id"`
	Span             Location `json:"span"`
	NormalizedCallee string   `json:"normalized_callee"`

	ContractReadOnlySafe       bool `json:"-"`
	ContractNonDestructive     bool `json:"-"`
	ContractIdempotentInit     bool `json:"-"`
	ContractUnreachableNetwork bool `json:"-"`
}

type UnattributedLead struct {
	RuleID           string   `json:"rule_id"`
	Category         string   `json:"category"`
	Span             Location `json:"span"`
	NormalizedCallee string   `json:"normalized_callee"`
	TaintedParameter string   `json:"tainted_parameter,omitempty"`
}

// ChainCandidate is a non-gating intra-server tool-chain signal consumed by
// Stage 2 escalation. It is never emitted as a finding or into SARIF.
type ChainCandidate struct {
	Kind          string   `json:"kind"` // "shared_state_sink" | "write_exec" | "lethal_trifecta"
	ProducerTools []string `json:"producer_tools"`
	ConsumerTool  string   `json:"consumer_tool,omitempty"`
	SharedSymbol  string   `json:"shared_symbol,omitempty"`
	LiteralKey    string   `json:"literal_key,omitempty"`
	SourceParam   string   `json:"source_param,omitempty"`
	SinkRuleID    string   `json:"sink_rule_id,omitempty"`
	SinkCallee    string   `json:"sink_callee,omitempty"`
	TrifectaBits  []string `json:"trifecta_bits,omitempty"` // sorted subset of "private_data", "untrusted_input", "external_egress"
	TaintContext  string   `json:"taint_context,omitempty"`
}

type EvalDependencyEdge struct {
	ProducerTool string `json:"producer_tool"`
	ConsumerTool string `json:"consumer_tool"`
	Reason       string `json:"reason"`
	Source       string `json:"source"` // "static_chain" | "llm"
}

type EvalSummary struct {
	CandidatesSelected  int                  `json:"candidates_selected"`
	CandidatesAttempted int                  `json:"candidates_attempted"`
	ConfirmedCount      int                  `json:"confirmed_count"`
	ExhaustedCount      int                  `json:"exhausted_count"`
	SkippedCount        int                  `json:"skipped_count"`
	TokensUsed          int                  `json:"tokens_used,omitempty"`
	DependencyEdges     []EvalDependencyEdge `json:"dependency_edges,omitempty"`
}

type Finding struct {
	ID                   string             `json:"id"`
	Fingerprint          string             `json:"fingerprint"`
	Origin               Origin             `json:"origin"`
	Family               Family             `json:"family"`
	Title                string             `json:"title"`
	Summary              string             `json:"summary"`
	Remediation          string             `json:"remediation"`
	Severity             Severity           `json:"severity"`
	Confidence           Confidence         `json:"confidence"`
	StaticStatus         StaticStatus       `json:"static_status"`
	DynamicStatus        DynamicStatus      `json:"dynamic_status"`
	DynamicReason        *DynamicReason     `json:"dynamic_reason"`
	Gating               bool               `json:"gating"`
	ToolID               string             `json:"tool_id"`
	SurfaceID            string             `json:"surface_id,omitempty"`
	Location             *Location          `json:"location"`
	Evidence             []EvidenceItem     `json:"evidence"`
	BehavioralAnomaly    *BehavioralAnomaly `json:"behavioral_anomaly,omitempty"`
	Mappings             Mappings           `json:"mappings"`
	Era                  ProtocolEra        `json:"era,omitempty"`
	NormativeLevel       NormativeLevel     `json:"normative_level,omitempty"`
	DeprecationMilestone string             `json:"deprecation_milestone,omitempty"` // e.g., "SEP-2596/2027-03-30"
}

// Surface returns the reported identity for both new surfaces and tool-only findings.
func (f Finding) Surface() string { return cmp.Or(f.SurfaceID, f.ToolID) }

type EvidenceItem struct {
	Kind            EvidenceKind   `json:"kind"`
	Source          EvidenceSource `json:"source"`
	Detail          string         `json:"detail"`
	RedactedExcerpt string         `json:"redacted_excerpt"`
}
type Mappings struct {
	CWE      []string `json:"cwe"`
	OWASP    []string `json:"owasp,omitempty"`     // e.g., "MCP01", "MCP07", "AST02"
	SpecRefs []string `json:"spec_refs,omitempty"` // e.g., "SEP-2243", "RFC-9728"
	CheckID  string   `json:"check_id,omitempty"`  // e.g., "HTTP-04", "AUTH-01", "SCH-01"
}
type Summary struct {
	CountsBySeverity      map[Severity]int      `json:"counts_by_severity"`
	CountsByStaticStatus  map[StaticStatus]int  `json:"counts_by_static_status"`
	CountsByDynamicStatus map[DynamicStatus]int `json:"counts_by_dynamic_status"`
	GatingCount           int                   `json:"gating_count"`
	CoverageComplete      bool                  `json:"coverage_complete"`
	PolicyPassed          bool                  `json:"policy_passed"`
	AnalysisExitCode      int                   `json:"analysis_exit_code"`
}

// Sort orders an owned report in place. Break ties on the complete record so
// worker completion order cannot change the artifact, even for duplicate keys.
func (r *ScanReport) Sort() {
	slices.Sort(r.Target.Languages)
	r.Target.Languages = slices.Compact(r.Target.Languages)
	c := &r.Coverage
	slices.SortFunc(c.FilesSkipped, func(a, b SkippedFile) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Reason, b.Reason))
	})
	c.ParseErrors = SortParseErrors(c.ParseErrors)
	slices.SortFunc(c.UnresolvedRegistrations, func(a, b UnresolvedRegistration) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Reason, b.Reason))
	})
	slices.SortFunc(c.UnresolvedDescriptions, func(a, b UnresolvedDescription) int {
		return cmp.Or(cmp.Compare(a.ToolID, b.ToolID), cmp.Compare(a.Field, b.Field))
	})
	slices.SortFunc(c.AnalysisLimits.CrossFileHelperCalls, func(a, b HelperCall) int {
		return cmp.Or(cmp.Compare(a.ToolID, b.ToolID), cmp.Compare(a.CalleeModule, b.CalleeModule))
	})
	c.AnalysisLimits.CrossFileHelperCalls = slices.Compact(c.AnalysisLimits.CrossFileHelperCalls)
	c.AnalysisLimits.EngineWarnings = SortEngineWarnings(c.AnalysisLimits.EngineWarnings)
	if c.RuntimeCoverage != nil {
		slices.Sort(c.StaticOnlyTools)
		slices.Sort(c.RuntimeOnlyTools)
		slices.Sort(c.AmbiguousJoins)
	}
	for _, t := range r.Inventory {
		order(t.Parameters, func(a, b Parameter) int { return cmp.Compare(a.Name, b.Name) })
		sortSinks(t.InferredSinks)
	}
	order(r.Inventory, func(a, b ToolFact) int { return cmp.Compare(a.ToolID, b.ToolID) })
	for _, res := range r.Resources {
		slices.Sort(res.Parameters)
		sortSinks(res.InferredSinks)
	}
	order(r.Resources, func(a, b ResourceFact) int { return cmp.Compare(a.ResourceID, b.ResourceID) })
	for _, p := range r.Prompts {
		order(p.Arguments, func(a, b PromptArgument) int { return cmp.Compare(a.Name, b.Name) })
		sortSinks(p.InferredSinks)
	}
	order(r.Prompts, func(a, b PromptFact) int { return cmp.Compare(a.PromptID, b.PromptID) })
	order(r.Transports, func(a, b TransportFact) int { return cmp.Compare(a.TransportID, b.TransportID) })
	order(r.ServerInstructions, func(a, b InstructionFact) int { return cmp.Compare(a.InstructionID, b.InstructionID) })
	for _, f := range r.Findings {
		slices.SortFunc(f.Evidence, func(a, b EvidenceItem) int {
			return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Source, b.Source), cmp.Compare(a.Detail, b.Detail), cmp.Compare(a.RedactedExcerpt, b.RedactedExcerpt))
		})
		slices.Sort(f.Mappings.CWE)
		slices.Sort(f.Mappings.OWASP)
		slices.Sort(f.Mappings.SpecRefs)
	}
	order(r.Findings, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(severityRank(b.Severity), severityRank(a.Severity)), cmp.Compare(a.ID, b.ID), cmp.Compare(a.Fingerprint, b.Fingerprint))
	})
	SortUnattributedLeads(r.UnattributedLeads)
	for i := range r.ChainCandidates {
		slices.Sort(r.ChainCandidates[i].ProducerTools)
		slices.Sort(r.ChainCandidates[i].TrifectaBits)
	}
	order(r.ChainCandidates, func(a, b ChainCandidate) int {
		return cmp.Or(
			cmp.Compare(a.Kind, b.Kind),
			cmp.Compare(a.ConsumerTool, b.ConsumerTool),
			cmp.Compare(a.SharedSymbol, b.SharedSymbol),
			cmp.Compare(a.LiteralKey, b.LiteralKey),
			cmp.Compare(a.SourceParam, b.SourceParam),
			cmp.Compare(a.SinkRuleID, b.SinkRuleID),
			cmp.Compare(a.SinkCallee, b.SinkCallee),
			slices.Compare(a.ProducerTools, b.ProducerTools),
			slices.Compare(a.TrifectaBits, b.TrifectaBits),
			cmp.Compare(a.TaintContext, b.TaintContext),
		)
	})
	if r.EvalSummary != nil {
		slices.SortFunc(r.EvalSummary.DependencyEdges, func(a, b EvalDependencyEdge) int {
			return cmp.Or(
				cmp.Compare(a.ProducerTool, b.ProducerTool),
				cmp.Compare(a.ConsumerTool, b.ConsumerTool),
				cmp.Compare(a.Source, b.Source),
				cmp.Compare(a.Reason, b.Reason),
			)
		})
	}
}

// SortUnattributedLeads orders an owned slice of unattributed leads deterministically.
func SortUnattributedLeads(items []UnattributedLead) {
	slices.SortFunc(items, func(a, b UnattributedLead) int {
		return cmp.Or(
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.Span.Path, b.Span.Path),
			cmp.Compare(a.Span.StartLine, b.Span.StartLine),
			cmp.Compare(a.Span.StartColumn, b.Span.StartColumn),
			cmp.Compare(a.NormalizedCallee, b.NormalizedCallee),
			cmp.Compare(a.TaintedParameter, b.TaintedParameter),
			cmp.Compare(a.Span.EndLine, b.Span.EndLine),
			cmp.Compare(a.Span.EndColumn, b.Span.EndColumn),
			cmp.Compare(a.Category, b.Category),
		)
	})
}

// SortParseErrors sorts and compacts an owned slice of parse errors.
func SortParseErrors(items []ParseError) []ParseError {
	slices.SortFunc(items, func(a, b ParseError) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Engine, b.Engine), cmp.Compare(a.Reason, b.Reason))
	})
	return slices.Compact(items)
}

// SortEngineWarnings sorts and compacts an owned slice of informational warnings.
func SortEngineWarnings(items []EngineWarning) []EngineWarning {
	slices.SortFunc(items, func(a, b EngineWarning) int {
		return cmp.Or(cmp.Compare(a.Engine, b.Engine), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.Detail, b.Detail))
	})
	return slices.Compact(items)
}

func sortSinks(sinks []Sink) {
	order(sinks, func(a, b Sink) int {
		return cmp.Or(cmp.Compare(a.Span.Path, b.Span.Path), cmp.Compare(a.Span.StartLine, b.Span.StartLine), cmp.Compare(a.Span.StartColumn, b.Span.StartColumn))
	})
}

func severityRank(s Severity) int {
	switch s {
	case Critical:
		return 5
	case High:
		return 4
	case Medium:
		return 3
	case Low:
		return 2
	case Info:
		return 1
	default:
		return 0
	}
}

func order[T any](items []T, primary func(T, T) int) {
	slices.SortFunc(items, func(a, b T) int {
		if n := primary(a, b); n != 0 {
			return n
		}
		// All callers use fixed report structs with JSON-encodable fields.
		left, _ := json.Marshal(a)
		right, _ := json.Marshal(b)
		return bytes.Compare(left, right)
	})
}
