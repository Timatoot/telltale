package model

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// Registration uses nil for an unresolved name. Path is a repo-relative POSIX path.
type Registration struct {
	Path       string
	Name       *string
	ByteOffset int
}

// ToolIDs returns IDs in the caller's input order. Numbering follows source
// order within each file, independently for each resolved name and for nil.
func ToolIDs(registrations []Registration) []string {
	indices := make([]int, len(registrations))
	for i := range indices {
		indices[i] = i
	}
	slices.SortStableFunc(indices, func(i, j int) int { return cmp.Compare(registrations[i].ByteOffset, registrations[j].ByteOffset) })
	type group struct {
		path, name string
		unresolved bool
	}
	counts := make(map[group]int)
	ids := make([]string, len(indices))
	for _, i := range indices {
		r := registrations[i]
		key := group{path: r.Path, unresolved: r.Name == nil}
		if r.Name != nil {
			key.name = *r.Name
		}
		counts[key]++
		ids[i] = ToolID(r.Path, r.Name, counts[key])
	}
	return ids
}

// ToolID formats a Python registration with a one-based ordinal.
func ToolID(path string, name *string, ordinal int) string {
	return ToolIDForLanguage(LangPython, path, name, ordinal)
}

// ToolIDForLanguage formats a static registration, or returns "" for an unknown language.
func ToolIDForLanguage(lang, path string, name *string, ordinal int) string {
	prefix := languagePrefix(lang)
	if prefix == "" {
		return ""
	}
	prefix += path + ":"
	if name == nil {
		return prefix + "?" + strconv.Itoa(ordinal)
	}
	if ordinal > 1 {
		return prefix + *name + "#" + strconv.Itoa(ordinal)
	}
	return prefix + *name
}

func languagePrefix(lang string) string {
	switch lang {
	case LangPython, "py":
		return "py:"
	case LangTypeScript, "ts":
		return "ts:"
	case LangJavaScript, "js":
		return "js:"
	default:
		return ""
	}
}

func ResourceIDForLanguage(lang, path string, uriOrName *string, ordinal int) string {
	id := ToolIDForLanguage(lang, EncodeSurfaceIDPath(path), uriOrName, ordinal)
	if id == "" {
		return ""
	}
	return "res:" + id
}

func LiveResourceID(uri string) string { return "live-res:" + uri }

func PromptIDForLanguage(lang, path string, name *string, ordinal int) string {
	id := ToolIDForLanguage(lang, EncodeSurfaceIDPath(path), name, ordinal)
	if id == "" {
		return ""
	}
	return "prompt:" + id
}

func LivePromptID(name string) string { return "live-prompt:" + name }

func InstructionIDForLanguage(lang, path string, ordinal int) string {
	prefix := languagePrefix(lang)
	if prefix == "" {
		return ""
	}
	return "instr:" + prefix + EncodeSurfaceIDPath(path) + "#" + strconv.Itoa(ordinal)
}

func TransportIDForLanguage(lang, path, kind string, ordinal int) string {
	prefix := languagePrefix(lang)
	if prefix == "" {
		return ""
	}
	return "transport:" + prefix + EncodeSurfaceIDPath(path) + ":" + kind + "#" + strconv.Itoa(ordinal)
}

// The path is the only escaped component. URI templates and names can contain
// literal colons and percent escapes of their own.
var surfacePathEscaper = strings.NewReplacer("%", "%25", ":", "%3A")

// EncodeSurfaceIDPath escapes the path component of a static surface ID.
func EncodeSurfaceIDPath(path string) string { return surfacePathEscaper.Replace(path) }

// DecodeSurfaceIDPath accepts exactly one layer of canonical path escaping.
func DecodeSurfaceIDPath(encoded string) (string, bool) {
	path, err := url.PathUnescape(encoded)
	return path, err == nil && EncodeSurfaceIDPath(path) == encoded
}

func LiveToolID(name string) string { return "live:" + name }

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// Fingerprint accepts canonical identity components, independent of the source span.
func Fingerprint(ruleID, path, toolName, anchor string) string {
	return digest(strings.Join([]string{ruleID, path, toolName, anchor}, "\x00"))
}

func PoisonFingerprint(ruleID, path, toolName, field, matchedContent string) string {
	return Fingerprint(ruleID, path, toolName, field+"\x00"+matchedContent)
}

func PromptPoisonFingerprint(ruleID, path, promptID, field, matchedContent string) string {
	return PoisonFingerprint(ruleID, path, promptID, field, matchedContent)
}

func InstructionPoisonFingerprint(ruleID, path, instructionID, matchedContent string) string {
	return PoisonFingerprint(ruleID, path, instructionID, "instructions", matchedContent)
}

// LivePoisonFingerprint takes the field text after docstring normalization.
func LivePoisonFingerprint(ruleID, toolName, field, normalizedText string) string {
	return Fingerprint(ruleID, "<runtime>", toolName, "live:"+field+"\x00"+digest(normalizedText))
}

func ContractFingerprint(ruleID, path, toolName, key, category, callee string, ordinal int) string {
	return Fingerprint(ruleID, path, toolName, strings.Join([]string{key, category, callee, strconv.Itoa(ordinal)}, "\x00"))
}

// ChainFingerprint identifies an intra-server cross-tool chain finding by its
// producer, consumer, and chain anchor independent of source spans.
func ChainFingerprint(ruleID, path, producerID, consumerID, anchor string) string {
	return digest(strings.Join([]string{ruleID, path, producerID, consumerID, anchor}, "\x00"))
}

func FSFingerprint(ruleID, path, toolName, param, callee string, ordinal int) string {
	return TaintSinkFingerprint(ruleID, path, toolName, param, callee, ordinal)
}

func TaintSinkFingerprint(ruleID, path, surfaceName, param, callee string, ordinal int) string {
	return Fingerprint(ruleID, path, surfaceName, strings.Join([]string{param, callee, strconv.Itoa(ordinal)}, "\x00"))
}

func TransportFingerprint(ruleID, path, kind, trigger string, ordinal int) string {
	return Fingerprint(ruleID, path, kind, strings.Join([]string{kind, trigger, strconv.Itoa(ordinal)}, "\x00"))
}

func OAuthFingerprint(ruleID, path, trigger string, ordinal int) string {
	return TransportFingerprint(ruleID, path, "oauth", trigger, ordinal)
}

// SamplingFingerprint identifies a static sampling finding independently of
// source line and column shifts.
func SamplingFingerprint(ruleID, path, trigger string, ordinal int) string {
	return Fingerprint(ruleID, path, "sampling", strings.Join([]string{trigger, strconv.Itoa(ordinal)}, "\x00"))
}

// SamplingIDForLanguage formats a synthetic per-file sampling surface ID.
func SamplingIDForLanguage(lang, path string, ordinal int) string {
	prefix := languagePrefix(lang)
	if prefix == "" {
		return ""
	}
	return "sampling:" + prefix + EncodeSurfaceIDPath(path) + "#" + strconv.Itoa(ordinal)
}
