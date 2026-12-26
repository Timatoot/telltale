// Package linttypes defines the shared, zero-dependency result contract for
// telltale's public offline analyzers (pkg/schemalint, pkg/skillaudit, and
// pkg/appaudit). It must remain free of internal imports, network access, and
// subprocess execution so CI callers can reuse the analyzers directly.
package linttypes

// Severity is the canonical report severity of a finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Location identifies a bounded source region in a repository-relative file.
type Location struct {
	Path        string `json:"path"`
	StartLine   int    `json:"start_line"`
	StartColumn int    `json:"start_column"`
	EndLine     int    `json:"end_line"`
	EndColumn   int    `json:"end_column"`
}

// Evidence describes one deterministic observation supporting a finding.
type Evidence struct {
	Kind            string `json:"kind"`
	Source          string `json:"source"`
	Detail          string `json:"detail"`
	RedactedExcerpt string `json:"redacted_excerpt"`
}

// Finding is the pure-Go, zero-internal-dependency output emitted by
// pkg/schemalint, pkg/skillaudit, and pkg/appaudit for CI reuse.
type Finding struct {
	RuleID         string   `json:"rule_id"`         // Canonical telltale ID, e.g. "SCHEMA-REMOTE-REF"
	CheckID        string   `json:"check_id"`        // Report check code, e.g. "SCH-01"
	Severity       Severity `json:"severity"`        // Canonical severity
	Deterministic  bool     `json:"deterministic"`   // true -> StaticStatus=proven; false -> StaticStatus=suspected
	Title          string   `json:"title"`           // Short finding title
	Summary        string   `json:"summary"`         // Explanatory summary
	Remediation    string   `json:"remediation"`     // Suggested fix
	Surface        string   `json:"surface"`         // Tool name, resource URI, or relative file path
	FieldPath      string   `json:"field_path"`      // JSON pointer, frontmatter key, or HTML element/attr anchor
	Line           int      `json:"line"`            // Optional 1-based line (0 if wire-only)
	Detail         string   `json:"detail"`          // Observation detail
	Excerpt        string   `json:"excerpt"`         // Redacted or bounded offending excerpt
	CWE            []string `json:"cwe"`             // CWE identifiers
	OWASP          []string `json:"owasp"`           // OWASP MCP/AST identifiers
	SpecRefs       []string `json:"spec_refs"`       // SEP or RFC references
	NormativeLevel string   `json:"normative_level"` // "MUST" | "SHOULD" | "Deprecated"
}
