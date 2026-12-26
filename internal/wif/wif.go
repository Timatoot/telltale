// Package wif provides pure-Go SPIFFE workload identity URI validation and
// static workload identity secret helpers shared by offline extraction and
// live probing. It has no network or internal package dependencies.
package wif

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

const (
	maxSPIFFEURIBytes   = 2048
	maxTrustDomainBytes = 255
)

// ValidateSPIFFEURI validates a SPIFFE workload identity URI against the
// SEP-1933 syntactic invariants. It returns nil for a valid URI and a
// descriptive error for the first violated invariant.
func ValidateSPIFFEURI(uri string) error {
	if uri == "" {
		return errors.New("spiffe URI is empty")
	}
	if len(uri) > maxSPIFFEURIBytes {
		return fmt.Errorf("spiffe URI exceeds %d bytes", maxSPIFFEURIBytes)
	}
	if !strings.HasPrefix(uri, "spiffe://") {
		lower := strings.ToLower(uri)
		if strings.HasPrefix(lower, "spiffe:") {
			if strings.HasPrefix(uri, "spiffe:") {
				return errors.New("spiffe URI must use spiffe:// authority syntax")
			}
			return errors.New("spiffe URI scheme must be lowercase spiffe")
		}
		return errors.New("spiffe URI scheme must be spiffe")
	}
	rest := strings.TrimPrefix(uri, "spiffe://")
	if rest == "" {
		return errors.New("spiffe URI trust domain is empty")
	}
	if strings.ContainsRune(rest, '?') {
		return errors.New("spiffe URI must not include a query")
	}
	if strings.ContainsRune(rest, '#') {
		return errors.New("spiffe URI must not include a fragment")
	}

	authority, path, hasPath := strings.Cut(rest, "/")
	if authority == "" {
		return errors.New("spiffe URI trust domain is empty")
	}
	if strings.ContainsRune(authority, '@') {
		return errors.New("spiffe URI must not include userinfo")
	}
	if strings.ContainsRune(authority, ':') {
		return errors.New("spiffe URI must not include a port")
	}
	if len(authority) > maxTrustDomainBytes {
		return fmt.Errorf("spiffe trust domain exceeds %d bytes", maxTrustDomainBytes)
	}
	if strings.ContainsRune(authority, '*') {
		return errors.New("spiffe trust domain must not contain wildcards")
	}
	for i := 0; i < len(authority); i++ {
		ch := authority[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-' {
			continue
		}
		if ch >= 'A' && ch <= 'Z' {
			return errors.New("spiffe trust domain must be lowercase")
		}
		return errors.New("spiffe trust domain contains a character outside [a-z0-9._-]")
	}
	if !hasPath {
		return nil
	}

	workloadPath := "/" + path
	if strings.ContainsRune(workloadPath, '*') {
		return errors.New("spiffe workload path must not contain wildcards")
	}
	for i := 0; i < len(workloadPath); i++ {
		ch := workloadPath[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
			ch == '.' || ch == '_' || ch == '-' || ch == '/' {
			continue
		}
		return errors.New("spiffe workload path contains a character outside [A-Za-z0-9._/-]")
	}
	for _, segment := range strings.Split(strings.TrimPrefix(workloadPath, "/"), "/") {
		switch segment {
		case "":
			return errors.New("spiffe workload path must not contain empty segments")
		case ".", "..":
			return errors.New("spiffe workload path must not contain . or .. segments")
		}
	}
	return nil
}

// NormalizedKey folds underscores, hyphens, and case so snake_case and
// camelCase configuration keys compare identically.
func NormalizedKey(key string) string {
	key = strings.ToLower(strings.TrimSpace(key))
	key = strings.ReplaceAll(key, "_", "")
	key = strings.ReplaceAll(key, "-", "")
	return key
}

// SecretKey classifies a hardcoded-secret configuration key and returns its
// canonical snake_case name.
func SecretKey(key string) (string, bool) {
	switch NormalizedKey(key) {
	case "clientsecret":
		return "client_secret", true
	case "workloadsecret":
		return "workload_secret", true
	case "privatekey":
		return "private_key", true
	default:
		return "", false
	}
}

// IsContextKey reports whether a configuration key declares OAuth/WIF/OIDC or
// SPIFFE context.
func IsContextKey(key string) bool {
	normalized := NormalizedKey(key)
	if normalized == "" {
		return false
	}
	for _, marker := range []string{"spiffe", "workload", "oidc", "federation", "trustdomain"} {
		if strings.Contains(normalized, marker) {
			return true
		}
	}
	return slices.Contains(splitContextKeySegments(key), "wif")
}

func splitContextKeySegments(key string) []string {
	var segments []string
	var current strings.Builder
	flush := func() {
		if current.Len() > 0 {
			segments = append(segments, strings.ToLower(current.String()))
			current.Reset()
		}
	}
	for i := 0; i < len(key); i++ {
		ch := key[i]
		isLower := ch >= 'a' && ch <= 'z'
		isUpper := ch >= 'A' && ch <= 'Z'
		isDigit := ch >= '0' && ch <= '9'
		if !isLower && !isUpper && !isDigit {
			flush()
			continue
		}
		if isUpper && current.Len() > 0 {
			prev := key[i-1]
			prevLowerOrDigit := (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9')
			prevUpper := prev >= 'A' && prev <= 'Z'
			nextLower := i+1 < len(key) && key[i+1] >= 'a' && key[i+1] <= 'z'
			if prevLowerOrDigit || (prevUpper && nextLower) {
				flush()
			}
		}
		current.WriteByte(ch)
	}
	flush()
	return segments
}

// IsHardcodedSecret reports whether value is a non-empty, non-placeholder
// literal that should be treated as a hardcoded credential.
func IsHardcodedSecret(value string) bool {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(trimmed)
	switch lower {
	case "test", "changeme", "change-me", "change_me", "<secret>", "secret",
		"placeholder", "example", "dummy", "todo", "none", "null", "undefined",
		"redacted", "replace-me", "replace_me", "your-secret", "your_secret",
		"your-client-secret", "your_client_secret", "client-secret", "private-key":
		return false
	}
	if strings.HasPrefix(lower, "<") && strings.HasSuffix(lower, ">") {
		return false
	}
	if strings.HasPrefix(lower, "your-") || strings.HasPrefix(lower, "your_") {
		return false
	}
	if (strings.HasPrefix(lower, "${") && strings.HasSuffix(lower, "}")) ||
		(strings.HasPrefix(lower, "{{") && strings.HasSuffix(lower, "}}")) {
		return false
	}
	return true
}

// IsTestPath reports whether repo-relative path belongs to a test directory or
// test fixture file whose literal credentials are not production configuration.
func IsTestPath(path string) bool {
	normalized := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	normalized = strings.TrimPrefix(normalized, "./")
	parts := strings.Split(normalized, "/")
	for _, part := range parts[:len(parts)-1] {
		switch part {
		case "test", "tests", "__tests__", "spec", "specs":
			return true
		}
	}
	base := parts[len(parts)-1]
	return strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") ||
		strings.HasSuffix(base, "_test.py")
}
