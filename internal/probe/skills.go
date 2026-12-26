package probe

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rawprobe"
	"github.com/Timatoot/telltale/internal/rules"
	"github.com/Timatoot/telltale/pkg/skillaudit"
)

const (
	skillsListMaxResponseBytes = 1 << 20
	skillsReadMaxResponseBytes = 1 << 20
	skillsMaxPages             = 50
	skillsMaxContentBytes      = 512 << 10
	skillsMaxDeclaredValues    = 64
	skillsMaxClaimValues       = 16
)

type skillContent struct {
	URI      string          `json:"uri"`
	MimeType string          `json:"mimeType"`
	Text     json.RawMessage `json:"text"`
	Blob     string          `json:"blob"`
}

type skillDeclaredValue struct {
	field string
	value string
	isURI bool
}

type skillDigestClaim struct {
	field string
	value string
}

type skillSizeClaim struct {
	field string
	raw   json.RawMessage
}

type skillDeclaration struct {
	name          string
	declared      []skillDeclaredValue
	primaryURI    string
	primaryPath   string
	dynamic       bool
	digestClaims  []skillDigestClaim
	sizeClaims    []skillSizeClaim
	nameFieldSeen bool
	nameFieldOK   bool
}

// CheckSkills implements SKL-01 read-only Agent Skills checks: it walks
// skills/list pagination, verifies declared names, paths, dynamic resources,
// and digest/byte-size parity against resources/read, and audits every fetched
// SKILL.md through pkg/skillaudit.
func CheckSkills(cc *CheckContext) CheckResult {
	if cc == nil || cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}
	entries, notApplicable, detail, inconclusive := probeSkillsList(cc)
	if inconclusive {
		return CheckResult{Status: StatusInconclusive, Detail: detail}
	}
	if notApplicable {
		return CheckResult{
			Status: StatusCompleted,
			Detail: "agent skills checks not_applicable: skills/list returned -32601 (method not found)",
		}
	}

	seen := make(map[string]bool)
	var findings []model.Finding
	add := func(finding model.Finding) {
		if finding.Origin == "" {
			finding.Origin = model.OriginRuntime
			finding.StaticStatus = model.None
			finding.DynamicStatus = model.Confirmed
		}
		if finding.Confidence == "" {
			finding.Confidence = model.ConfidenceHigh
		}
		if finding.Era == "" {
			finding.Era = cc.Era
		}
		key := finding.ID + "\x00" + finding.Surface() + "\x00" + finding.Fingerprint
		if seen[key] {
			return
		}
		seen[key] = true
		findings = append(findings, finding)
	}

	for _, rawEntry := range entries {
		entryFindings, entryDetail, entryInconclusive := auditSkillEntry(cc, rawEntry)
		if entryInconclusive {
			return CheckResult{Status: StatusInconclusive, Detail: entryDetail}
		}
		for _, finding := range entryFindings {
			add(finding)
		}
	}
	sortProbeFindings(findings)
	return CheckResult{Status: StatusCompleted, Findings: findings}
}

func probeSkillsList(cc *CheckContext) (entries []json.RawMessage, notApplicable bool, detail string, inconclusive bool) {
	seenCursors := make(map[string]bool)
	cursor := ""
	for page := 0; page < skillsMaxPages; page++ {
		var params any
		if cursor != "" {
			params = map[string]any{"cursor": cursor}
		}
		resp, err := appsProbePost(cc, "skills/list", params, skillsListMaxResponseBytes)
		if err != nil {
			return nil, false, "skills/list probe failed", true
		}
		if resp.Truncated {
			return nil, false, "truncated skills/list response", true
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			if page == 0 {
				if rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body); err == nil &&
					rpcResp.Error != nil && rpcResp.Error.Code == rawprobe.ErrCodeMethodNotFound {
					return nil, true, "", false
				}
			}
			break
		}
		rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
		if err != nil {
			return nil, false, "malformed skills/list response", true
		}
		if rpcResp.Error != nil {
			if rpcResp.Error.Code == rawprobe.ErrCodeMethodNotFound && page == 0 {
				return nil, true, "", false
			}
			break
		}
		var result struct {
			Skills     []json.RawMessage `json:"skills"`
			NextCursor string            `json:"nextCursor"`
		}
		if err := json.Unmarshal(rpcResp.Result, &result); err != nil {
			return nil, false, "malformed skills/list result", true
		}
		entries = append(entries, result.Skills...)
		if result.NextCursor == "" || seenCursors[result.NextCursor] {
			break
		}
		seenCursors[result.NextCursor] = true
		cursor = result.NextCursor
	}
	return entries, false, "", false
}

func auditSkillEntry(cc *CheckContext, rawEntry json.RawMessage) ([]model.Finding, string, bool) {
	decl, ok := parseSkillDeclaration(rawEntry)
	if !ok {
		return nil, "malformed skills/list entry", true
	}
	surface := skillEntrySurface(decl)
	var findings []model.Finding

	parityProblems := skillNameParityProblems(decl)
	if len(parityProblems) > 0 {
		findings = append(findings, cc.probeFinding(
			findingSkillIntegrityMismatch,
			surface,
			"name_parity",
			fmt.Sprintf("Agent skill name/path parity violation: %s.", strings.Join(parityProblems, "; ")),
		))
	}

	var traversalProblems []string
	seenTraversal := make(map[string]bool)
	for _, declared := range decl.declared {
		if !skillHasTraversal(declared.value) {
			continue
		}
		problem := fmt.Sprintf("%s %s contains traversal, backslash, or NUL", declared.field, skillQuote(declared.value))
		if seenTraversal[problem] {
			continue
		}
		seenTraversal[problem] = true
		traversalProblems = append(traversalProblems, problem)
	}
	if len(traversalProblems) > 0 {
		findings = append(findings, cc.probeFinding(
			findingSkillIntegrityMismatch,
			surface,
			"path_traversal",
			fmt.Sprintf("Agent skill declares unsafe resource URI/path (%s).", strings.Join(traversalProblems, "; ")),
		))
	}

	if decl.dynamic {
		findings = append(findings, cc.probeFinding(
			findingSkillDynamicResources,
			surface,
			"resources_dynamic",
			fmt.Sprintf("Agent skill %s declares \"resources\": \"dynamic\", allowing referenced resources to change outside SHA-256 pinning.", skillQuote(skillDisplayName(decl))),
		))
	}

	skillURI := decl.primaryURI
	if skillURI == "" {
		skillURI = deriveSkillURI(decl)
	}
	if skillURI == "" || skillHasTraversal(skillURI) {
		return findings, "", false
	}

	content, detail, inconclusive := fetchSkillDocument(cc, skillURI)
	if inconclusive {
		return nil, detail, true
	}
	if len(content) > skillsMaxContentBytes {
		return nil, "skills resources/read content exceeds 512 KiB bound", true
	}

	sum := sha256.Sum256(content)
	hexDigest := hex.EncodeToString(sum[:])

	var digestMismatches []string
	for _, claim := range decl.digestClaims {
		if skillDigestMatches(claim.value, sum[:], hexDigest) {
			continue
		}
		digestMismatches = append(digestMismatches, fmt.Sprintf(
			"%s %s does not match fetched SKILL.md sha256:%s", claim.field, skillQuote(claim.value), hexDigest,
		))
	}
	if len(digestMismatches) > 0 {
		findings = append(findings, cc.probeFinding(
			findingSkillIntegrityMismatch,
			surface,
			"digest_mismatch",
			fmt.Sprintf("Agent skill digest parity mismatch: %s.", strings.Join(digestMismatches, "; ")),
		))
	}

	var sizeMismatches []string
	for _, claim := range decl.sizeClaims {
		advertised, valid := parseSkillSizeClaim(claim.raw)
		if valid && advertised == int64(len(content)) {
			continue
		}
		if valid {
			sizeMismatches = append(sizeMismatches, fmt.Sprintf(
				"%s=%d does not match fetched SKILL.md size=%d", claim.field, advertised, len(content),
			))
		} else {
			sizeMismatches = append(sizeMismatches, fmt.Sprintf(
				"%s=%s is not a valid byte size (fetched size=%d)", claim.field, skillQuote(string(bytes.TrimSpace(claim.raw))), len(content),
			))
		}
	}
	if len(sizeMismatches) > 0 {
		findings = append(findings, cc.probeFinding(
			findingSkillIntegrityMismatch,
			surface,
			"size_mismatch",
			fmt.Sprintf("Agent skill byte-size parity mismatch: %s.", strings.Join(sizeMismatches, "; ")),
		))
	}

	audit := skillaudit.AuditSkill(skillURI, content, skillaudit.Options{})
	for _, lintFinding := range audit.Findings {
		anchor := lintFinding.FieldPath
		if anchor == "body" || anchor == "allowed-tools" || anchor == "" {
			anchor = fmt.Sprintf("%s@L%d:%s", anchor, lintFinding.Line, lintFinding.Detail)
		}
		finding := rules.AdaptPkgFinding(lintFinding, rules.PkgAdaptOptions{
			Origin:    model.OriginRuntime,
			Era:       cc.Era,
			Endpoint:  probeReportEndpoint(cc),
			SurfaceID: surface,
			Family:    model.FamilySkillSecurity,
			Anchor:    anchor,
		})
		finding.Location = nil
		findings = append(findings, finding)
	}
	return findings, "", false
}

func fetchSkillDocument(cc *CheckContext, skillURI string) ([]byte, string, bool) {
	resp, err := appsProbePost(cc, "resources/read", map[string]any{"uri": skillURI}, skillsReadMaxResponseBytes)
	if err != nil {
		return nil, "skills resources/read probe failed", true
	}
	if resp.Truncated {
		return nil, "truncated skills resources/read response", true
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Sprintf("skills resources/read returned HTTP %d", resp.StatusCode), true
	}
	rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
	if err != nil {
		return nil, "malformed skills resources/read response", true
	}
	if rpcResp.Error != nil {
		return nil, "skills resources/read returned a JSON-RPC error", true
	}
	var result struct {
		Contents []skillContent `json:"contents"`
	}
	if err := json.Unmarshal(rpcResp.Result, &result); err != nil {
		return nil, "malformed skills resources/read result", true
	}
	if len(result.Contents) == 0 {
		return nil, "", false
	}
	content := result.Contents[0]
	for _, candidate := range result.Contents {
		if candidate.URI == skillURI {
			content = candidate
			break
		}
	}
	data, err := skillContentBytes(content)
	if err != nil {
		return nil, "invalid skills resources/read content", true
	}
	return data, "", false
}

func skillContentBytes(content skillContent) ([]byte, error) {
	text := bytes.TrimSpace(content.Text)
	if len(text) > 0 && !bytes.Equal(text, []byte("null")) {
		var decoded string
		if err := json.Unmarshal(content.Text, &decoded); err != nil {
			return nil, err
		}
		return []byte(decoded), nil
	}
	if content.Blob == "" {
		return nil, nil
	}
	for _, encoding := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.RawURLEncoding,
		base64.URLEncoding,
	} {
		decoded, err := encoding.DecodeString(content.Blob)
		if err == nil {
			return decoded, nil
		}
	}
	return nil, fmt.Errorf("invalid base64 blob")
}

func parseSkillDeclaration(rawEntry json.RawMessage) (skillDeclaration, bool) {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(rawEntry, &object); err != nil || object == nil {
		return skillDeclaration{}, false
	}
	decl := skillDeclaration{}
	if rawName, ok := object["name"]; ok && !isJSONNull(rawName) {
		decl.nameFieldSeen = true
		var name string
		if err := json.Unmarshal(rawName, &name); err == nil {
			decl.name = strings.TrimSpace(name)
			decl.nameFieldOK = true
		}
	}
	addDeclared := func(field, value string, allowPrimary bool) {
		value = strings.TrimSpace(value)
		if value == "" || len(decl.declared) >= skillsMaxDeclaredValues {
			return
		}
		isURI := strings.Contains(value, "://")
		decl.declared = append(decl.declared, skillDeclaredValue{field: field, value: value, isURI: isURI})
		if allowPrimary {
			if isURI && strings.HasPrefix(strings.ToLower(value), "skill://") {
				if decl.primaryURI == "" || (!skillBaseIsSkillMD(decl.primaryURI) && skillBaseIsSkillMD(value)) {
					decl.primaryURI = value
				}
			}
		}
		if allowPrimary && !isURI {
			if decl.primaryPath == "" || (!skillPathBaseIsSkillMD(decl.primaryPath) && skillPathBaseIsSkillMD(value)) {
				decl.primaryPath = value
			}
		}
	}

	for _, field := range []string{"uri", "resourceUri", "resource_uri", "resourceURI", "resource"} {
		if raw, ok := object[field]; ok && !isJSONNull(raw) {
			for _, value := range skillStringValues(raw, 0) {
				addDeclared(field, value, true)
			}
		}
	}
	for _, field := range []string{"path", "relativePath", "relative_path", "resourcePath", "resource_path", "file", "filePath", "file_path", "directory", "dir", "files"} {
		if raw, ok := object[field]; ok && !isJSONNull(raw) {
			for _, value := range skillStringValues(raw, 0) {
				addDeclared(field, value, true)
			}
		}
	}
	if raw, ok := object["resources"]; ok && !isJSONNull(raw) {
		values, dynamic := parseSkillResources(raw)
		decl.dynamic = dynamic
		for _, value := range values {
			allowPrimary := strings.HasPrefix(strings.ToLower(strings.TrimSpace(value)), "skill://") || skillPathBaseIsSkillMD(value)
			addDeclared("resources", value, allowPrimary)
		}
	}

	for _, field := range []string{"sha256", "digest"} {
		raw, ok := object[field]
		if !ok || isJSONNull(raw) {
			continue
		}
		values := skillClaimStringValues(raw)
		if len(values) == 0 {
			values = []string{strings.TrimSpace(string(raw))}
		}
		for _, value := range values {
			if len(decl.digestClaims) >= skillsMaxClaimValues {
				break
			}
			decl.digestClaims = append(decl.digestClaims, skillDigestClaim{field: field, value: strings.TrimSpace(value)})
		}
	}
	for _, field := range []string{"size", "byteSize", "byte_size"} {
		raw, ok := object[field]
		if !ok || isJSONNull(raw) {
			continue
		}
		if len(decl.sizeClaims) >= skillsMaxClaimValues {
			break
		}
		copied := append(json.RawMessage(nil), raw...)
		decl.sizeClaims = append(decl.sizeClaims, skillSizeClaim{field: field, raw: copied})
	}
	return decl, true
}

func skillStringValues(raw json.RawMessage, depth int) []string {
	if depth > 4 || len(raw) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil
	}
	var out []string
	var walk func(any, int)
	walk = func(node any, level int) {
		if level > 4 || len(out) >= skillsMaxDeclaredValues {
			return
		}
		switch typed := node.(type) {
		case string:
			if trimmed := strings.TrimSpace(typed); trimmed != "" {
				out = append(out, trimmed)
			}
		case []any:
			for _, child := range typed {
				walk(child, level+1)
				if len(out) >= skillsMaxDeclaredValues {
					return
				}
			}
		case map[string]any:
			for _, key := range []string{"uri", "resourceUri", "resource_uri", "path", "relativePath", "relative_path", "resourcePath", "resource_path", "file", "filePath", "file_path"} {
				child, ok := typed[key]
				if !ok {
					continue
				}
				walk(child, level+1)
				if len(out) >= skillsMaxDeclaredValues {
					return
				}
			}
		}
	}
	walk(value, 0)
	return out
}

func parseSkillResources(raw json.RawMessage) ([]string, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, false
	}
	var out []string
	dynamic := false
	var walk func(any, int)
	walk = func(node any, depth int) {
		if depth > 6 || len(out) >= skillsMaxDeclaredValues {
			return
		}
		switch typed := node.(type) {
		case string:
			trimmed := strings.TrimSpace(typed)
			if strings.EqualFold(trimmed, "dynamic") {
				dynamic = true
				return
			}
			if trimmed != "" {
				out = append(out, trimmed)
			}
		case []any:
			for _, child := range typed {
				walk(child, depth+1)
				if len(out) >= skillsMaxDeclaredValues {
					return
				}
			}
		case map[string]any:
			if v, ok := typed["dynamic"]; ok {
				if b, ok := v.(bool); ok && b {
					dynamic = true
				}
			}
			for _, key := range []string{"mode", "type", "kind", "policy"} {
				if v, ok := typed[key].(string); ok && strings.EqualFold(strings.TrimSpace(v), "dynamic") {
					dynamic = true
				}
			}
			for _, key := range []string{"uri", "resourceUri", "resource_uri", "path", "relativePath", "relative_path", "resourcePath", "resource_path", "file", "filePath", "file_path"} {
				child, ok := typed[key]
				if !ok {
					continue
				}
				walk(child, depth+1)
				if len(out) >= skillsMaxDeclaredValues {
					return
				}
			}
		}
	}
	walk(value, 0)
	return out, dynamic
}

func skillClaimStringValues(raw json.RawMessage) []string {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil
	}
	var out []string
	var walk func(any, int)
	walk = func(node any, depth int) {
		if depth > 2 || len(out) >= skillsMaxClaimValues {
			return
		}
		switch typed := node.(type) {
		case string:
			if trimmed := strings.TrimSpace(typed); trimmed != "" {
				out = append(out, trimmed)
			}
		case []any:
			for _, child := range typed {
				walk(child, depth+1)
			}
		case map[string]any:
			for _, key := range []string{"sha256", "value", "hex", "digest"} {
				child, ok := typed[key]
				if !ok {
					continue
				}
				walk(child, depth+1)
			}
		}
	}
	walk(value, 0)
	return out
}

func skillEntrySurface(decl skillDeclaration) string {
	if decl.primaryURI != "" {
		return decl.primaryURI
	}
	if derived := deriveSkillURI(decl); derived != "" {
		return derived
	}
	if name := skillDisplayName(decl); name != "" {
		return "skill:" + name
	}
	return "skills/list"
}

func skillDisplayName(decl skillDeclaration) string {
	if decl.name != "" {
		return decl.name
	}
	if decl.primaryPath != "" {
		return decl.primaryPath
	}
	if decl.primaryURI != "" {
		return decl.primaryURI
	}
	return "skills/list"
}

func deriveSkillURI(decl skillDeclaration) string {
	name := strings.TrimSpace(decl.name)
	if name != "" && !strings.ContainsAny(name, "/\\\x00") && name != "." && name != ".." {
		return "skill://" + name + "/SKILL.md"
	}
	if decl.primaryPath != "" && !skillHasTraversal(decl.primaryPath) {
		trimmed := strings.TrimPrefix(decl.primaryPath, "./")
		trimmed = strings.TrimPrefix(trimmed, "/")
		if trimmed != "" {
			return "skill://" + trimmed
		}
	}
	return ""
}

func skillBaseIsSkillMD(rawURI string) bool {
	parsed, err := url.Parse(rawURI)
	if err != nil {
		return false
	}
	return pathBase(parsed.Path) == "SKILL.md"
}

func skillPathBaseIsSkillMD(value string) bool {
	normalized := strings.TrimRight(value, "/")
	if normalized == "" {
		return false
	}
	if idx := strings.LastIndexAny(normalized, "/\\"); idx >= 0 {
		normalized = normalized[idx+1:]
	}
	return normalized == "SKILL.md"
}

func pathBase(value string) string {
	value = strings.TrimRight(value, "/")
	if value == "" {
		return ""
	}
	if idx := strings.LastIndexByte(value, '/'); idx >= 0 {
		return value[idx+1:]
	}
	return value
}

func skillNameParityProblems(decl skillDeclaration) []string {
	var problems []string
	name := decl.name
	if decl.nameFieldSeen && !decl.nameFieldOK {
		problems = append(problems, "name field is not a string")
	}
	if name == "" {
		problems = append(problems, "skill name is empty")
	} else if issue := skillNameCompatibilityIssue(name); issue != "" {
		problems = append(problems, fmt.Sprintf("name %s: %s", skillQuote(name), issue))
	} else {
		if !skillHasTraversal(decl.primaryURI) {
			if parsed, err := url.Parse(decl.primaryURI); err == nil && parsed.User != nil {
				problems = append(problems, "URI must not contain userinfo")
			} else if segment, ok := skillURIParitySegment(decl.primaryURI); ok && segment != name {
				problems = append(problems, fmt.Sprintf("name %s does not match URI segment %s", skillQuote(name), skillQuote(segment)))
			}
		}
		if !skillHasTraversal(decl.primaryPath) {
			if segment, ok := skillPathParitySegment(decl.primaryPath); ok && segment != name {
				problems = append(problems, fmt.Sprintf("name %s does not match path segment %s", skillQuote(name), skillQuote(segment)))
			}
		}
	}
	return problems
}

func skillNameCompatibilityIssue(name string) string {
	if !utf8.ValidString(name) {
		return "name is not valid UTF-8"
	}
	for _, r := range name {
		if r > 0x7f {
			return fmt.Sprintf("name contains non-ASCII/combining/compatibility codepoint U+%04X (NFKC parity risk)", r)
		}
		isLDH := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-'
		if !isLDH {
			return fmt.Sprintf("name contains non-LDH character %q", r)
		}
	}
	return ""
}

func skillURIParitySegment(rawURI string) (string, bool) {
	if rawURI == "" {
		return "", false
	}
	parsed, err := url.Parse(rawURI)
	if err != nil {
		return "", false
	}
	host := parsed.Host
	if parsed.User != nil {
		return "", false
	}
	if parsed.Hostname() != "" && parsed.Port() != "" {
		host = parsed.Host
	}
	pathValue := parsed.Path
	if pathValue == "" && parsed.RawPath != "" {
		if decoded, err := url.PathUnescape(parsed.RawPath); err == nil {
			pathValue = decoded
		}
	}
	trimmed := strings.Trim(pathValue, "/")
	var segments []string
	if trimmed != "" {
		segments = strings.Split(trimmed, "/")
	}
	if len(segments) > 0 && segments[len(segments)-1] == "SKILL.md" {
		segments = segments[:len(segments)-1]
	}
	if len(segments) > 0 {
		return segments[len(segments)-1], true
	}
	if host != "" {
		return host, true
	}
	return "", false
}

func skillPathParitySegment(value string) (string, bool) {
	if value == "" {
		return "", false
	}
	trimmed := strings.Trim(value, "/")
	if trimmed == "" {
		return "", false
	}
	segments := strings.FieldsFunc(trimmed, func(r rune) bool { return r == '/' || r == '\\' })
	if len(segments) == 0 {
		return "", false
	}
	if segments[len(segments)-1] == "SKILL.md" {
		segments = segments[:len(segments)-1]
	}
	if len(segments) == 0 {
		return "", false
	}
	return segments[len(segments)-1], true
}

func skillHasTraversal(value string) bool {
	if value == "" {
		return false
	}
	if strings.ContainsRune(value, '\x00') || strings.Contains(value, "\\") {
		return true
	}
	if hasEncodedOrRawDotDot(value) {
		return true
	}
	if decoded, err := url.PathUnescape(value); err == nil && decoded != value {
		if strings.ContainsRune(decoded, '\x00') || strings.Contains(decoded, "\\") {
			return true
		}
		return hasEncodedOrRawDotDot(decoded)
	}
	return false
}

func hasEncodedOrRawDotDot(value string) bool {
	if strings.Contains(value, "../") || strings.Contains(value, "..\\") {
		return true
	}
	for _, segment := range strings.FieldsFunc(value, func(r rune) bool { return r == '/' || r == '\\' }) {
		if segment == ".." {
			return true
		}
	}
	return false
}

func skillDigestMatches(advertised string, sum []byte, hexDigest string) bool {
	text := strings.TrimSpace(advertised)
	if text == "" {
		return false
	}
	candidates := []string{text}
	lower := strings.ToLower(text)
	for _, prefix := range []string{"sha256:", "sha-256:", "sha256=", "sha-256="} {
		if strings.HasPrefix(lower, prefix) {
			candidates = append(candidates, strings.TrimSpace(text[len(prefix):]))
		}
	}
	for _, prefix := range []string{"sha256-", "sha-256-"} {
		if strings.HasPrefix(lower, prefix) {
			payload := strings.TrimSpace(text[len(prefix):])
			for _, encoding := range []*base64.Encoding{
				base64.StdEncoding,
				base64.RawStdEncoding,
				base64.RawURLEncoding,
				base64.URLEncoding,
			} {
				if decoded, err := encoding.DecodeString(payload); err == nil && bytes.Equal(decoded, sum) {
					return true
				}
			}
			candidates = append(candidates, payload)
		}
	}
	for _, candidate := range candidates {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		if len(candidate) == len(hexDigest) && strings.EqualFold(candidate, hexDigest) {
			return true
		}
		if decoded, err := hex.DecodeString(candidate); err == nil && bytes.Equal(decoded, sum) {
			return true
		}
		for _, encoding := range []*base64.Encoding{
			base64.StdEncoding,
			base64.RawStdEncoding,
			base64.RawURLEncoding,
			base64.URLEncoding,
		} {
			if decoded, err := encoding.DecodeString(candidate); err == nil && bytes.Equal(decoded, sum) {
				return true
			}
		}
	}
	return false
}

func parseSkillSizeClaim(raw json.RawMessage) (int64, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return 0, false
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return 0, false
	}
	switch typed := value.(type) {
	case json.Number:
		size, err := strconv.ParseInt(string(typed), 10, 64)
		if err != nil || size < 0 {
			return 0, false
		}
		return size, true
	case string:
		size, err := strconv.ParseInt(strings.TrimSpace(typed), 10, 64)
		if err != nil || size < 0 {
			return 0, false
		}
		return size, true
	default:
		return 0, false
	}
}

func isJSONNull(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}

func skillQuote(value string) string {
	value = strings.ToValidUTF8(value, "\uFFFD")
	runes := []rune(value)
	if len(runes) > 120 {
		runes = append(runes[:120], []rune("...")...)
	}
	return strconv.Quote(string(runes))
}
