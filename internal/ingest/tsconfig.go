package ingest

import (
	"bytes"
	"encoding/json"
	"io"
	"path"
	"strings"
	"unicode/utf8"
)

const (
	maxTSConfigBytes  = 256 << 10
	maxTSConfigs      = 64
	maxTSPathPatterns = 256
	maxTSPathTargets  = 8
	maxTSConfigDepth  = 256
)

// TSConfigAliases describes one configuration in the repository's POSIX namespace.
type TSConfigAliases struct {
	Dir          string              // snapshot-relative config directory ("." for the root)
	BaseURL      string              // snapshot-relative; empty when baseUrl was omitted
	Paths        map[string][]string // cleaned targets relative to BaseURL, or Dir when omitted
	PatternOrder []string            // declaration order for equal-prefix wildcard matches
}

// Targets returns snapshot-relative templates in TypeScript's fallback order.
// Share the common base in storage: a long baseUrl repeated across 2,048
// short targets could otherwise expand a small input into hundreds of MiB.
func (c TSConfigAliases) Targets(pattern string) []string {
	base := c.BaseURL
	if base == "" {
		base = c.Dir
	}
	var result []string
	for _, target := range c.Paths[pattern] {
		result = append(result, path.Join(base, target))
	}
	return result
}

func readTSConfig(r io.Reader, dir string) (TSConfigAliases, bool, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxTSConfigBytes+1))
	if err != nil {
		return TSConfigAliases{}, false, err
	}
	if len(data) > maxTSConfigBytes {
		return TSConfigAliases{}, false, nil
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(data) || !stripJSONC(data) {
		return TSConfigAliases{}, false, nil
	}
	config, ok := parseAliases(data, dir)
	return config, ok, nil
}

// stripJSONC blanks comments and trailing commas in place. Keeping token
// boundaries intact lets encoding/json reject malformed input such as 1/**/2.
func stripJSONC(data []byte) bool {
	depth, last, comma := 0, byte(0), -1
	for i := 0; i < len(data); i++ {
		c := data[i]
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		case '/':
			if i+1 == len(data) {
				return false
			}
			end := i + 2
			switch data[i+1] {
			case '/':
				for end < len(data) && data[end] != '\r' && data[end] != '\n' {
					end++
				}
			case '*':
				n := bytes.Index(data[end:], []byte("*/"))
				if n < 0 {
					return false
				}
				end += n + 2
			default:
				return false
			}
			for j := i; j < end; j++ {
				data[j] = ' '
			}
			i = end - 1
			continue
		case '"':
			i++
			for ; i < len(data) && data[i] != '"'; i++ {
				if data[i] == '\\' {
					i++
				}
			}
			if i >= len(data) {
				return false
			}
		case '{', '[':
			depth++
			if depth > maxTSConfigDepth {
				return false
			}
		case '}', ']':
			depth--
			if depth < 0 {
				return false
			}
			if comma >= 0 {
				data[comma] = ' '
			}
		}
		comma = -1
		if c == ',' && last != '{' && last != '[' && last != ',' {
			comma = i
		}
		last = c
	}
	return depth == 0
}

func parseAliases(data []byte, dir string) (TSConfigAliases, bool) {
	// Maps keep key comparisons case sensitive. Unknown fields are data only.
	var top, opts map[string]json.RawMessage
	if json.Unmarshal(data, &top) != nil || top == nil {
		return TSConfigAliases{}, false
	}
	if raw, ok := top["compilerOptions"]; ok && (json.Unmarshal(raw, &opts) != nil || opts == nil) {
		return TSConfigAliases{}, false
	}
	c := TSConfigAliases{Dir: dir}
	base := dir
	if raw, ok := opts["baseUrl"]; ok {
		var value *string
		if json.Unmarshal(raw, &value) != nil || value == nil || strings.Contains(*value, "*") {
			return TSConfigAliases{}, false
		}
		rel, ok := relativeTSPath(*value)
		if !ok {
			return TSConfigAliases{}, false
		}
		base = path.Join(dir, rel)
		if base == ".." || strings.HasPrefix(base, "../") {
			return TSConfigAliases{}, false
		}
		c.BaseURL = base
	}
	var rawPaths map[string][]*string
	if raw, ok := opts["paths"]; ok {
		// The containing object was already validated by json.Unmarshal.
		d := json.NewDecoder(bytes.NewReader(raw))
		if token, err := d.Token(); err != nil || token != json.Delim('{') {
			return TSConfigAliases{}, false
		}
		rawPaths = make(map[string][]*string)
		for d.More() {
			token, err := d.Token()
			pattern, ok := token.(string)
			if err != nil || !ok {
				return TSConfigAliases{}, false
			}
			if _, exists := rawPaths[pattern]; !exists {
				if len(c.PatternOrder) >= maxTSPathPatterns {
					return TSConfigAliases{}, false
				}
				c.PatternOrder = append(c.PatternOrder, pattern)
			}
			var targets []*string
			if d.Decode(&targets) != nil {
				return TSConfigAliases{}, false
			}
			rawPaths[pattern] = targets
		}
	}
	baseDepth := 0
	if base != "." {
		baseDepth = strings.Count(base, "/") + 1
	}
	if len(rawPaths) > 0 {
		c.Paths = make(map[string][]string, len(rawPaths))
	}
	for pattern, targets := range rawPaths {
		if targets == nil || len(targets) > maxTSPathTargets {
			return TSConfigAliases{}, false
		}
		var safe []string
		for _, elem := range targets {
			if elem == nil {
				return TSConfigAliases{}, false
			}
			value := *elem
			if value == "" {
				continue
			}
			target, ok := relativeTSPath(value)
			if !ok {
				continue
			}
			// A cleaned path can only escape via leading parent components.
			rest := target
			depth := baseDepth
			for strings.HasPrefix(rest, "../") {
				rest = rest[3:]
				depth--
			}
			if depth < 0 || (depth == 0 && rest == "..") {
				continue
			}
			safe = append(safe, target)
		}
		if len(safe) > 0 {
			c.Paths[pattern] = safe
		}
	}
	return c, true
}

func relativeTSPath(value string) (string, bool) {
	value = strings.ReplaceAll(value, "\\", "/")
	if strings.ContainsRune(value, 0) || path.IsAbs(value) || isDrivePath(value) {
		return "", false
	}
	// Cleaning through a wildcard before import substitution can change
	// which file it denotes when the capture spans several components.
	clean := path.Clean(value)
	if isDrivePath(clean) || strings.Count(clean, "*") != strings.Count(value, "*") {
		return "", false
	}
	return clean, true
}

func isDrivePath(s string) bool {
	return len(s) >= 2 && s[1] == ':' && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z'))
}
