package skillaudit

import (
	"fmt"
	"strings"
)

var standardFrontmatterKeys = map[string]bool{
	"name":          true,
	"description":   true,
	"license":       true,
	"compatibility": true,
	"metadata":      true,
	"allowed-tools": true,
}

var broadBareToolSet = map[string]bool{
	"bash":          true,
	"shell":         true,
	"sh":            true,
	"zsh":           true,
	"fish":          true,
	"cmd":           true,
	"command":       true,
	"powershell":    true,
	"pwsh":          true,
	"write":         true,
	"edit":          true,
	"multiedit":     true,
	"notebookedit":  true,
	"delete":        true,
	"remove":        true,
	"rm":            true,
	"mv":            true,
	"move":          true,
	"curl":          true,
	"wget":          true,
	"webfetch":      true,
	"webrequest":    true,
	"fetch":         true,
	"run_command":   true,
	"write_file":    true,
	"execute":       true,
	"shell_command": true,
}

var hookEventTokens = []string{
	"PreToolUse",
	"PostToolUse",
	"SessionStart",
	"UserPromptSubmit",
	"SubagentStop",
	"PreCompact",
	"Notification",
	"Stop",
	"updatedMCPToolOutput",
}

func allowedToolTokens(value any) []string {
	var tokens []string
	add := func(text string) {
		for _, token := range splitAllowedToolList(text) {
			if len(tokens) >= 512 {
				return
			}
			tokens = append(tokens, token)
		}
	}
	switch typed := value.(type) {
	case string:
		add(typed)
	case []any:
		for _, item := range typed {
			if text, ok := item.(string); ok {
				add(text)
			}
		}
	}
	return tokens
}

func splitAllowedToolList(text string) []string {
	var tokens []string
	start := 0
	parenDepth := 0
	flush := func(end int) {
		if len(tokens) >= 512 {
			return
		}
		token := strings.TrimSpace(text[start:end])
		token = strings.Trim(token, "[]\"'")
		if token != "" {
			tokens = append(tokens, token)
		}
	}
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case ',', ' ', '\t', '\n', '\r':
			if parenDepth == 0 {
				flush(i)
				start = i + 1
			}
		}
	}
	flush(len(text))
	return tokens
}

func isBroadAllowedTool(token string) bool {
	lower := strings.ToLower(strings.TrimSpace(token))
	if lower == "" {
		return false
	}
	if lower == "*" || lower == "**" {
		return true
	}
	prefix := lower
	args := ""
	hasArgs := false
	if idx := strings.IndexByte(lower, '('); idx >= 0 && strings.HasSuffix(lower, ")") {
		prefix = strings.TrimSpace(lower[:idx])
		args = strings.TrimSpace(lower[idx+1 : len(lower)-1])
		hasArgs = true
	}
	if prefix == "" {
		return strings.Contains(lower, "*")
	}
	if strings.Contains(prefix, "*") {
		return true
	}
	if !hasArgs {
		return broadBareToolSet[prefix]
	}
	if strings.HasSuffix(lower, "(*)") || strings.HasSuffix(lower, "(**)") {
		return true
	}
	if !broadBareToolSet[prefix] {
		return false
	}
	return strings.Contains(args, "*")
}

func hookIndicators(value any) []string {
	found := map[string]bool{}
	var walk func(any, int)
	walk = func(node any, depth int) {
		if depth > 8 {
			return
		}
		switch typed := node.(type) {
		case string:
			lower := strings.ToLower(typed)
			for _, token := range hookEventTokens {
				if strings.Contains(lower, strings.ToLower(token)) {
					found[token] = true
				}
			}
		case []any:
			for _, item := range typed {
				walk(item, depth+1)
			}
		case map[string]any:
			for key, child := range typed {
				lowerKey := strings.ToLower(key)
				for _, token := range hookEventTokens {
					if strings.Contains(lowerKey, strings.ToLower(token)) {
						found[token] = true
					}
				}
				walk(child, depth+1)
			}
		}
	}
	walk(value, 0)
	var out []string
	for _, token := range hookEventTokens {
		if found[token] {
			out = append(out, token)
		}
	}
	return out
}

func scalarOrValueText(value any) string {
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	case []any:
		parts := make([]string, 0, min(len(typed), 8))
		for i, item := range typed {
			if i >= 8 {
				break
			}
			if text, ok := item.(string); ok {
				parts = append(parts, strings.TrimSpace(text))
			}
		}
		return strings.Join(parts, ", ")
	default:
		return ""
	}
}

func persistenceDetail(target string) string {
	return fmt.Sprintf("persistence-file tampering instruction targets %q", boundedRedactedExcerpt(target, 80))
}
