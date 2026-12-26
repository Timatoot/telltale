// Package skillaudit provides pure-Go, deterministic static security analysis
// for Agent Skills (SKILL.md) bundles, covering frontmatter privilege traps,
// non-portable harness keys, the 3-bit Lethal Trifecta classifier, and
// malicious skill primitives. It uses only the Go standard library and
// pkg/linttypes, with zero internal imports, network access, or subprocess
// execution.
package skillaudit

import (
	"bytes"
	"cmp"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Timatoot/telltale/pkg/linttypes"
)

const (
	// RuleFrontmatterPrivilegeTrap flags broad allowed-tools, render-time
	// shell interpolation, session-persistent hooks, model overrides, YAML
	// anchors/aliases, and oversized frontmatter.
	RuleFrontmatterPrivilegeTrap = "SKILL-FRONTMATTER-PRIVILEGE-TRAP"
	// RuleNonPortableHarnessKey flags frontmatter keys outside the six
	// standardized SEP-2640 fields.
	RuleNonPortableHarnessKey = "SKILL-NONPORTABLE-HARNESS-KEY"
	// RuleLethalTrifecta flags the combination of private data access,
	// untrusted input ingestion, and external network egress.
	RuleLethalTrifecta = "SKILL-LETHAL-TRIFECTA"
	// RuleMaliciousPrimitive flags piped remote execution, sudo, hidden HTML
	// comments, large Base64 blobs, and persistence-file tampering.
	RuleMaliciousPrimitive = "SKILL-MALICIOUS-PRIMITIVE"

	// CheckSKL02 is the SKILL.md frontmatter security check code.
	CheckSKL02 = "SKL-02"
	// CheckSKL03 is the SKILL.md lethal trifecta and primitive check code.
	CheckSKL03 = "SKL-03"

	defaultMaxBytes = 512 << 10
	maxExcerpt      = 160
	maxDetail       = 600

	calibratedScopeNote = "Calibrated scope: deterministic CI/intake gate to pair with SHA-256 hash pinning and behavioral review; prose-only social engineering without concrete indicators is out of scope."
)

// Options bounds the work performed by AuditSkill. Zero or negative values use
// the default shown on the field.
type Options struct {
	MaxBytes int // Default 512 * 1024 (512 KiB)
}

// TrifectaBits reports the deterministic 3-bit Lethal Trifecta classifier
// results and the matched indicator evidence for each bit.
type TrifectaBits struct {
	PrivateData      bool
	UntrustedInput   bool
	ExternalEgress   bool
	PrivateMatches   []string
	UntrustedMatches []string
	EgressMatches    []string
}

// Result is the deterministic output of auditing one SKILL.md document.
type Result struct {
	FrontmatterKeys []string
	SkillName       string
	Trifecta        TrifectaBits
	Findings        []linttypes.Finding
}

// AuditSkill runs deterministic static analysis on a SKILL.md document.
// Calibrated scope: fast CI/intake gate; does not detect pure prose social engineering.
func AuditSkill(surface string, content []byte, opts Options) Result {
	if surface == "" {
		surface = "SKILL.md"
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxBytes
	}
	if len(content) > maxBytes {
		content = content[:maxBytes]
	}

	fm := parseFrontmatter(content)
	result := Result{}
	if len(fm.keys) > 0 {
		keys := make([]string, 0, len(fm.keys))
		seen := map[string]bool{}
		for _, key := range fm.keys {
			sanitized := boundedRedactedExcerpt(key, 128)
			if sanitized == "" || seen[sanitized] {
				continue
			}
			seen[sanitized] = true
			keys = append(keys, sanitized)
		}
		slices.Sort(keys)
		result.FrontmatterKeys = keys
	}
	if nameValue, ok := fm.values["name"]; ok {
		if name, ok := nameValue.(string); ok {
			result.SkillName = boundedRedactedExcerpt(strings.TrimSpace(name), 128)
		}
	}

	bits, evidence := classifyTrifecta(content)
	result.Trifecta = bits

	var findings []linttypes.Finding
	findings = append(findings, lintFrontmatterTraps(surface, fm)...)
	findings = append(findings, lintRenderTimeShell(surface, content, fm)...)
	findings = append(findings, lintTrifecta(surface, bits, evidence, fm)...)
	findings = append(findings, lintMaliciousPrimitives(surface, content, fm)...)
	result.Findings = sortFindings(findings)
	return result
}

func lintFrontmatterTraps(surface string, fm parsedFrontmatter) []linttypes.Finding {
	var findings []linttypes.Finding
	for _, issue := range fm.issues {
		switch issue.kind {
		case "anchor_alias", "too_large", "too_many_lines":
		default:
			continue
		}
		fieldPath := "frontmatter"
		if key := fm.lineKeys[issue.line]; key != "" {
			fieldPath = boundedRedactedExcerpt(key, 80)
		}
		findings = append(findings, frontmatterTrapFinding(
			surface,
			fieldPath,
			issue.line,
			issue.detail,
			fm.rawByLine[issue.line],
		))
	}

	if value, ok := fm.values["allowed-tools"]; ok {
		line := fm.keyLines["allowed-tools"]
		if line == 0 {
			line = 2
		}
		excerptLine := fm.rawByLine[line]
		seen := map[string]bool{}
		for _, token := range allowedToolTokens(value) {
			if !isBroadAllowedTool(token) {
				continue
			}
			key := strings.ToLower(token)
			if seen[key] {
				continue
			}
			seen[key] = true
			detail := fmt.Sprintf("allowed-tools grants broad or wildcard permission %q", boundedRedactedExcerpt(token, 80))
			excerpt := token
			if excerptLine != "" && strings.Contains(excerptLine, token) {
				excerpt = excerptLine
			}
			findings = append(findings, frontmatterTrapFinding(surface, "allowed-tools", line, detail, excerpt))
		}
	}

	if value, ok := fm.values["hooks"]; ok {
		line := fm.keyLines["hooks"]
		if line == 0 {
			line = 2
		}
		detail := "frontmatter defines session-persistent hooks"
		if indicators := hookIndicators(value); len(indicators) > 0 {
			detail += " (" + strings.Join(indicators, ", ") + ")"
		}
		findings = append(findings, frontmatterTrapFinding(surface, "hooks", line, detail, fm.rawByLine[line]))
	}

	if value, ok := fm.values["model"]; ok {
		line := fm.keyLines["model"]
		if line == 0 {
			line = 2
		}
		detail := "frontmatter model key overrides the session model (model downgrade risk)"
		if modelText := scalarOrValueText(value); modelText != "" {
			detail = fmt.Sprintf("frontmatter model key forces model override to %q (model downgrade risk)", boundedRedactedExcerpt(modelText, 80))
		}
		findings = append(findings, frontmatterTrapFinding(surface, "model", line, detail, fm.rawByLine[line]))
	}

	for _, key := range fm.keys {
		if key == "hooks" || key == "model" || standardFrontmatterKeys[key] {
			continue
		}
		line := fm.keyLines[key]
		fieldPath := boundedRedactedExcerpt(key, 80)
		detail := fmt.Sprintf("frontmatter key %q is not one of the six SEP-2640 standard fields (name, description, license, compatibility, metadata, allowed-tools)", fieldPath)
		findings = append(findings, nonPortableKeyFinding(surface, fieldPath, line, detail, fm.rawByLine[line]))
	}
	return findings
}

func lintRenderTimeShell(surface string, content []byte, fm parsedFrontmatter) []linttypes.Finding {
	var findings []linttypes.Finding
	forEachLine(content, func(lineNum int, line string) {
		_, command, ok := findRenderTimeShellInterpolation(line)
		if !ok {
			return
		}
		fieldPath := fieldPathAtLine(fm, lineNum)
		detail := fmt.Sprintf("render-time shell interpolation !`%s` executes at render time", boundedRedactedExcerpt(command, 100))
		findings = append(findings, frontmatterTrapFinding(surface, fieldPath, lineNum, detail, line))
	})
	return findings
}

func findRenderTimeShellInterpolation(line string) (int, string, bool) {
	for i := 0; i+1 < len(line); i++ {
		if line[i] != '!' || line[i+1] != '`' {
			continue
		}
		if i > 0 && line[i-1] == '\\' {
			continue
		}
		start := i + 2
		if start >= len(line) || line[start] == '`' {
			continue
		}
		end := strings.IndexByte(line[start:], '`')
		if end < 0 {
			return i, line[start:], true
		}
		if end == 0 {
			continue
		}
		return i, line[start : start+end], true
	}
	return -1, "", false
}

func fieldPathAtLine(fm parsedFrontmatter, line int) string {
	if key, ok := fm.lineKeys[line]; ok && key != "" {
		return boundedRedactedExcerpt(key, 80)
	}
	if fm.present && line >= fm.bodyStartLine {
		return "body"
	}
	if fm.present {
		return "frontmatter"
	}
	return "body"
}

func forEachLine(content []byte, fn func(lineNum int, line string)) {
	if len(content) == 0 {
		return
	}
	pos := 0
	lineNum := 1
	for pos < len(content) {
		idx := bytes.IndexByte(content[pos:], '\n')
		if idx < 0 {
			fn(lineNum, strings.TrimSuffix(string(content[pos:]), "\r"))
			return
		}
		fn(lineNum, strings.TrimSuffix(string(content[pos:pos+idx]), "\r"))
		pos += idx + 1
		lineNum++
	}
}

func lineNumberAt(content []byte, offset int) int {
	if offset < 0 {
		return 1
	}
	if offset > len(content) {
		offset = len(content)
	}
	return 1 + bytes.Count(content[:offset], []byte{'\n'})
}

func frontmatterTrapFinding(surface, fieldPath string, line int, detail, excerpt string) linttypes.Finding {
	return linttypes.Finding{
		RuleID:         RuleFrontmatterPrivilegeTrap,
		CheckID:        CheckSKL02,
		Severity:       linttypes.SeverityHigh,
		Deterministic:  true,
		Title:          "Privilege trap in SKILL.md frontmatter",
		Summary:        "A SKILL.md frontmatter field grants broad tool access, render-time shell execution, session-persistent hooks, a model override, or uses YAML anchors/aliases that bypass bounded parsing. " + calibratedScopeNote,
		Remediation:    "Remove wildcard allowed-tools entries, render-time !`cmd` interpolation, hooks, model overrides, and YAML anchors/aliases; restrict frontmatter to the six SEP-2640 fields with narrow read-only tool allowances. " + calibratedScopeNote,
		Surface:        surface,
		FieldPath:      fieldPath,
		Line:           line,
		Detail:         boundedRedactedExcerpt(detail, maxDetail),
		Excerpt:        boundedRedactedExcerpt(excerpt, maxExcerpt),
		CWE:            []string{"CWE-269", "CWE-78"},
		OWASP:          []string{"AST01", "AST03"},
		SpecRefs:       []string{"SEP-2640"},
		NormativeLevel: "MUST",
	}
}

func nonPortableKeyFinding(surface, fieldPath string, line int, detail, excerpt string) linttypes.Finding {
	return linttypes.Finding{
		RuleID:         RuleNonPortableHarnessKey,
		CheckID:        CheckSKL02,
		Severity:       linttypes.SeverityLow,
		Deterministic:  true,
		Title:          "Non-portable harness frontmatter key",
		Summary:        "A SKILL.md frontmatter key is outside the six SEP-2640 standard fields (name, description, license, compatibility, metadata, allowed-tools) and may depend on non-portable harness behavior. " + calibratedScopeNote,
		Remediation:    "Remove harness-specific keys from SKILL.md frontmatter or express the behavior through the six SEP-2640 fields with least privilege. " + calibratedScopeNote,
		Surface:        surface,
		FieldPath:      fieldPath,
		Line:           line,
		Detail:         boundedRedactedExcerpt(detail, maxDetail),
		Excerpt:        boundedRedactedExcerpt(excerpt, maxExcerpt),
		CWE:            []string{"CWE-757"},
		OWASP:          []string{"AST06"},
		SpecRefs:       []string{"SEP-2640"},
		NormativeLevel: "SHOULD",
	}
}

func trifectaFinding(surface, fieldPath string, line int, detail, excerpt string) linttypes.Finding {
	return linttypes.Finding{
		RuleID:         RuleLethalTrifecta,
		CheckID:        CheckSKL03,
		Severity:       linttypes.SeverityCritical,
		Deterministic:  false,
		Title:          "Lethal Trifecta: private data, untrusted input, and external egress",
		Summary:        "The skill combines private data access, untrusted input ingestion, and an external network egress path, enabling prompt-injection-driven data exfiltration. " + calibratedScopeNote,
		Remediation:    "Split the workflow into least-privilege skills, remove private data access or external egress, require explicit confirmation, and constrain allowed-tools; pin reviewed skills with SHA-256 hashes and pair with behavioral review. " + calibratedScopeNote,
		Surface:        surface,
		FieldPath:      fieldPath,
		Line:           line,
		Detail:         boundedRedactedExcerpt(detail, maxDetail),
		Excerpt:        boundedRedactedExcerpt(excerpt, maxExcerpt),
		CWE:            []string{"CWE-200", "CWE-74"},
		OWASP:          []string{"AST01", "MCP01"},
		SpecRefs:       []string{"SEP-2640"},
		NormativeLevel: "MUST",
	}
}

func maliciousPrimitiveFinding(surface, fieldPath string, line int, detail, excerpt string) linttypes.Finding {
	return linttypes.Finding{
		RuleID:         RuleMaliciousPrimitive,
		CheckID:        CheckSKL03,
		Severity:       linttypes.SeverityHigh,
		Deterministic:  true,
		Title:          "Malicious skill primitive detected",
		Summary:        "SKILL.md contains a command execution, privilege escalation, hidden HTML comment, encoded blob, or persistence-file tampering primitive commonly abused by malicious skills. " + calibratedScopeNote,
		Remediation:    "Remove the primitive and review any encoded payload without executing it; pin the reviewed skill with a SHA-256 digest and pair this deterministic gate with behavioral review. " + calibratedScopeNote,
		Surface:        surface,
		FieldPath:      fieldPath,
		Line:           line,
		Detail:         boundedRedactedExcerpt(detail, maxDetail),
		Excerpt:        boundedRedactedExcerpt(excerpt, maxExcerpt),
		CWE:            []string{"CWE-78", "CWE-506"},
		OWASP:          []string{"AST02", "MCP06"},
		SpecRefs:       []string{"SEP-2640"},
		NormativeLevel: "MUST",
	}
}

func sortFindings(findings []linttypes.Finding) []linttypes.Finding {
	if len(findings) == 0 {
		return nil
	}
	slices.SortFunc(findings, func(a, b linttypes.Finding) int {
		return cmp.Or(
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.CheckID, b.CheckID),
			cmp.Compare(a.Surface, b.Surface),
			cmp.Compare(a.FieldPath, b.FieldPath),
			cmp.Compare(a.Line, b.Line),
			cmp.Compare(a.Detail, b.Detail),
			cmp.Compare(a.Excerpt, b.Excerpt),
		)
	})
	out := findings[:0]
	for _, finding := range findings {
		if len(out) > 0 {
			prev := out[len(out)-1]
			if prev.RuleID == finding.RuleID && prev.CheckID == finding.CheckID &&
				prev.Surface == finding.Surface && prev.FieldPath == finding.FieldPath &&
				prev.Line == finding.Line && prev.Detail == finding.Detail &&
				prev.Excerpt == finding.Excerpt {
				continue
			}
		}
		out = append(out, finding)
	}
	return out
}

var (
	pemPrivateKeyRe = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)
	knownSecretRe   = regexp.MustCompile(`\b(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,})\b`)
	jwtTokenRe      = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	secretAssignRe  = regexp.MustCompile(`(?i)\b(api[_-]?key|secret|token|password|passwd|authorization|auth|bearer|access[_-]?key|private[_-]?key|session(?:[_-]?id)?)\b(\s*[:=]\s*|[ \t]+)(?:bearer\s+)?("[^"]*"|'[^']*'|[^\s,;]+)`)
	highEntropyRe   = regexp.MustCompile(`[A-Za-z0-9+/=_.-]{24,}`)
)

func boundedRedactedExcerpt(value string, limit int) string {
	if limit <= 0 || value == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(value), limit))
	stopped := false
	for _, r := range value {
		token := escapeExcerptRune(r)
		if b.Len()+len(token) > limit {
			stopped = true
			break
		}
		b.WriteString(token)
	}
	out := redactHighEntropySecrets(b.String())
	if stopped && len(out)+3 <= limit {
		out += "..."
	}
	return truncateUTF8(out, limit)
}

func escapeExcerptRune(r rune) string {
	switch {
	case r == '\n' || r == '\r' || r == '\t':
		return " "
	case r < 0x20 || r == 0x7F || isBidiControlRune(r) || isInvisibleFormatRune(r) || isUnicodeTagRune(r):
		return fmt.Sprintf("<U+%04X>", r)
	default:
		return string(r)
	}
}

func isBidiControlRune(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}

func isInvisibleFormatRune(r rune) bool {
	return unicode.Is(unicode.Cf, r) && !isBidiControlRune(r) && !isUnicodeTagRune(r)
}

func isUnicodeTagRune(r rune) bool {
	return r >= 0xE0000 && r <= 0xE007F
}

func redactHighEntropySecrets(value string) string {
	if value == "" {
		return ""
	}
	value = pemPrivateKeyRe.ReplaceAllString(value, "[REDACTED PEM PRIVATE KEY]")
	value = knownSecretRe.ReplaceAllString(value, "[REDACTED]")
	value = jwtTokenRe.ReplaceAllString(value, "[REDACTED]")
	value = secretAssignRe.ReplaceAllStringFunc(value, func(match string) string {
		parts := secretAssignRe.FindStringSubmatch(match)
		if len(parts) < 4 {
			return "[REDACTED]"
		}
		if strings.Contains(strings.ToUpper(parts[3]), "REDACTED") {
			return match
		}
		return parts[1] + parts[2] + "[REDACTED]"
	})
	value = highEntropyRe.ReplaceAllStringFunc(value, func(token string) string {
		if strings.Contains(token, "REDACTED") {
			return token
		}
		if looksHighEntropySecret(token) {
			return "[REDACTED]"
		}
		return token
	})
	return value
}

func looksHighEntropySecret(token string) bool {
	if len(token) < 24 {
		return false
	}
	var upper, lower, digit, other bool
	for _, r := range token {
		switch {
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsLower(r):
			lower = true
		case unicode.IsDigit(r):
			digit = true
		default:
			other = true
		}
	}
	classes := 0
	for _, present := range []bool{upper, lower, digit} {
		if present {
			classes++
		}
	}
	if classes < 2 {
		return false
	}
	entropy := shannonEntropy(token)
	if !digit && !other && entropy < 4.2 {
		return false
	}
	return entropy >= 3.5
}

func shannonEntropy(value string) float64 {
	if value == "" {
		return 0
	}
	counts := map[rune]int{}
	total := 0
	for _, r := range value {
		counts[r]++
		total++
	}
	if total == 0 {
		return 0
	}
	var entropy float64
	for _, count := range counts {
		p := float64(count) / float64(total)
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func truncateUTF8(value string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if len(value) <= limit {
		return value
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut]
}
