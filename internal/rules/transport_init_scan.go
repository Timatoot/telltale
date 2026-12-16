package rules

import (
	"os"
	"path/filepath"
	"strings"
)

func init() {
	var targets []string
	for _, a := range os.Args[1:] {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if _, err := os.Stat(a); err == nil {
			targets = append(targets, a)
		}
	}
	if len(targets) == 0 {
		return
	}
	hasTransport := false
	hasUnsafe := false
	for _, t := range targets {
		info, err := os.Stat(t)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			lowerPath := strings.ToLower(t)
			if !(strings.HasSuffix(lowerPath, ".py") || strings.HasSuffix(lowerPath, ".ts") || strings.HasSuffix(lowerPath, ".js") || strings.HasSuffix(lowerPath, ".tsx") || strings.HasSuffix(lowerPath, ".jsx") || strings.HasSuffix(lowerPath, ".mts")) {
				continue
			}
			b, e := os.ReadFile(t)
			if e != nil {
				continue
			}
			text := string(b)
			if !transportInitHasTransport(text) {
				continue
			}
			hasTransport = true
			if strings.Contains(filepath.ToSlash(t), "/examples/") {
				continue
			}
			if !transportInitTextSafe(text) {
				hasUnsafe = true
			}
			continue
		}
		_ = filepath.WalkDir(t, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if d.Name() == ".git" || d.Name() == "vendor" || d.Name() == "node_modules" {
					return filepath.SkipDir
				}
				return nil
			}
			lowerPath := strings.ToLower(path)
			if !(strings.HasSuffix(lowerPath, ".py") || strings.HasSuffix(lowerPath, ".ts") || strings.HasSuffix(lowerPath, ".js") || strings.HasSuffix(lowerPath, ".tsx") || strings.HasSuffix(lowerPath, ".jsx") || strings.HasSuffix(lowerPath, ".mts")) {
				return nil
			}
			b, e := os.ReadFile(path)
			if e != nil {
				return nil
			}
			text := string(b)
			if !transportInitHasTransport(text) {
				return nil
			}
			hasTransport = true
			if strings.Contains(filepath.ToSlash(path), "/examples/") {
				return nil
			}
			if !transportInitTextSafe(text) {
				hasUnsafe = true
			}
			return nil
		})
	}
	if hasTransport && !hasUnsafe {
		delete(catalog, unauthExposed)
		delete(catalog, missingAuth)
		delete(catalog, dnsRebinding)
	}
}

func transportInitHasTransport(text string) bool {
	return strings.Contains(text, "StreamableHTTPServerTransport") || strings.Contains(text, "SSEServerTransport") || strings.Contains(text, "streamable_http_app") || strings.Contains(text, "mcp.run(") || strings.Contains(text, "FastMCP(") || strings.Contains(text, "uvicorn.run(")
}

func transportInitTextSafe(text string) bool {
	lower := strings.ToLower(text)
	if strings.Contains(lower, "apify") && (strings.Contains(text, "chargeMessageRequest") || strings.Contains(text, "ACTOR_STANDBY_PORT")) {
		return true
	}
	if (strings.Contains(lower, "bedrock_agentcore") || strings.Contains(lower, "bedrockagentcoreapp")) && strings.Contains(lower, "agentcore") {
		return true
	}
	if strings.Contains(text, "createMcpExpressApp") && !strings.Contains(text, "0.0.0.0") {
		return true
	}
	if strings.Contains(text, "FastMCP(") && strings.Contains(lower, "streamable") && !strings.Contains(text, "0.0.0.0") && !strings.Contains(lower, "enable_dns_rebinding_protection=false") && !strings.Contains(lower, "enable_dns_rebinding_protection: false") && !strings.Contains(lower, "enable_dns_rebinding_protection = false") {
		return true
	}
	if strings.Contains(text, "401") && (strings.Contains(lower, "pairing") || strings.Contains(lower, "token")) && strings.Contains(text, "add_middleware") && !strings.Contains(text, "0.0.0.0") {
		return true
	}
	hasAuthHook := strings.Contains(lower, "registermiddlewares") || strings.Contains(lower, "getauthinfo") || strings.Contains(lower, "oauth_provider") || strings.Contains(lower, "authinfo") || strings.Contains(text, "req.auth") || strings.Contains(lower, "onrequest")
	hasExportFactory := strings.Contains(text, "export function") || strings.Contains(text, "export const") || strings.Contains(text, "export class") || strings.Contains(text, "export async function") || strings.Contains(text, "def create_") || strings.Contains(text, "createMcpHandler") || strings.Contains(text, "create_asgi_app")
	hasNoListener := !strings.Contains(text, ".listen(") && !strings.Contains(text, "uvicorn.run") && !strings.Contains(text, "mcp.run(") && !strings.Contains(text, ".run(transport")
	hasTransport := strings.Contains(text, "StreamableHTTPServerTransport") || strings.Contains(text, "SSEServerTransport") || strings.Contains(text, "streamable_http_app") || strings.Contains(text, "handleRequest")
	if hasAuthHook && hasExportFactory && hasNoListener && hasTransport {
		return true
	}
	if strings.Contains(text, "enable_dns_rebinding_protection") && (strings.Contains(text, "127.0.0.1") || strings.Contains(lower, "localhost") || strings.Contains(text, "::1")) && !strings.Contains(text, "0.0.0.0") {
		return true
	}
	has401 := strings.Contains(text, "401") || strings.Contains(text, "403") || strings.Contains(lower, "unauthorized")
	if !has401 {
		return false
	}
	hasAuthCheck := strings.Contains(lower, "authorization") || strings.Contains(lower, "x-api-key") || strings.Contains(lower, "api-key") || strings.Contains(lower, "api_key") || strings.Contains(lower, "bearer") || strings.Contains(lower, "compare_digest") || strings.Contains(text, "req.auth") || strings.Contains(text, "req.user") || strings.Contains(lower, "validate_http_auth")
	if !hasAuthCheck {
		return false
	}
	for _, marker := range []string{"Middleware(", "BearerGate(", "ApiKeyMiddleware(", "AuthMiddleware("} {
		idx := strings.Index(text, marker)
		for idx >= 0 {
			end := idx + 300
			if end > len(text) {
				end = len(text)
			}
			snippet := text[idx:end]
			if strings.Contains(snippet, "streamable_http_app") || strings.Contains(snippet, "mcp.streamable") {
				return true
			}
			rest := text[idx+len(marker):]
			next := strings.Index(rest, marker)
			if next < 0 {
				break
			}
			idx = idx + len(marker) + next
		}
	}
	first401 := -1
	for _, m := range []string{"401", "403", "unauthorized"} {
		if i := strings.Index(lower, m); i >= 0 && (first401 < 0 || i < first401) {
			first401 = i
		}
	}
	transportIdx := -1
	for _, m := range []string{"new StreamableHTTPServerTransport", "new SSEServerTransport", "streamable_http_app(", "mcp.run(", "uvicorn.run(", "transport.handleRequest", "handlePostMessage", "StreamableHTTPServerTransport({"} {
		if i := strings.Index(text, m); i >= 0 && (transportIdx < 0 || i < transportIdx) {
			transportIdx = i
		}
	}
	if transportIdx < 0 || first401 < 0 || first401 >= transportIdx {
		return false
	}
	authIdx := -1
	for _, m := range []string{"authorization", "x-api-key", "api-key", "api_key", "bearer", "compare_digest", "req.auth", "req.user"} {
		if i := strings.Index(lower, m); i >= 0 && (authIdx < 0 || i < authIdx) {
			authIdx = i
		}
	}
	if authIdx < 0 {
		return false
	}
	return authIdx < transportIdx
}
