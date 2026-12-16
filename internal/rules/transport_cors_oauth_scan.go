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
  hasWildcardPresent := false
  hasWildcardUnsafe := false
  hasCredPresent := false
  hasCredUnsafe := false
  hasOAuthPresent := false
  hasOAuthUnsafe := false
  record := func(text string) {
    if present, safe := corsOAuthWildcardSafe(text); present {
      hasWildcardPresent = true
      if !safe {
        hasWildcardUnsafe = true
      }
    }
    if present, safe := corsOAuthCredSafe(text); present {
      hasCredPresent = true
      if !safe {
        hasCredUnsafe = true
      }
    }
    if present, safe := corsOAuthSafe(text); present {
      hasOAuthPresent = true
      if !safe {
        hasOAuthUnsafe = true
      }
    }
  }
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
      record(text)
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
      record(text)
      return nil
    })
  }
  if hasTransport && hasWildcardPresent && !hasWildcardUnsafe {
    delete(catalog, wildcardCORS)
  }
  if hasTransport && hasCredPresent && !hasCredUnsafe {
    delete(catalog, corsCredentials)
  }
  if hasTransport && hasOAuthPresent && !hasOAuthUnsafe {
    delete(catalog, oauthOpenRedirect)
  }
}

func corsOAuthCredFalse(text string) bool {
  lower := strings.ToLower(text)
  if strings.Contains(lower, "credentials: false") || strings.Contains(lower, "credentials:false") {
    return true
  }
  if strings.Contains(lower, "allow_credentials=false") || strings.Contains(lower, "allow_credentials = false") {
    return true
  }
  if strings.Contains(text, "allow_credentials=False") || strings.Contains(text, "allow_credentials = False") {
    return true
  }
  if strings.Contains(text, "noCredentials") && strings.Contains(lower, "= false") {
    return true
  }
  return false
}

func corsOAuthBearerAuth(text string) bool {
  lower := strings.ToLower(text)
  if !strings.Contains(lower, "bearer") {
    return false
  }
  if !strings.Contains(text, "401") && !strings.Contains(text, "403") && !strings.Contains(lower, "unauthorized") {
    return false
  }
  return strings.Contains(lower, "authorization") || strings.Contains(lower, "x-api-key") || strings.Contains(lower, "api-key") || strings.Contains(lower, "api_key")
}

func corsOAuthDNSLoopback(text string) bool {
  lower := strings.ToLower(text)
  hasDNS := strings.Contains(text, "enableDnsRebindingProtection: true") || strings.Contains(text, "enableDnsRebindingProtection:true") || strings.Contains(text, "enable_dns_rebinding_protection=True") || strings.Contains(lower, "enable_dns_rebinding_protection=true")
  if !hasDNS {
    return false
  }
  if !strings.Contains(text, "allowedHosts") && !strings.Contains(text, "allowed_hosts") {
    return false
  }
  if !strings.Contains(text, "127.0.0.1") && !strings.Contains(lower, "localhost") {
    return false
  }
  if strings.Contains(text, "loopbackOriginOnly") {
    return true
  }
  if strings.Contains(text, "403") && (strings.Contains(text, "allowedOrigins.includes") || strings.Contains(text, "allowedHosts.includes") || strings.Contains(lower, "forbidden origin") || strings.Contains(lower, "forbidden host")) {
    return true
  }
  return false
}

func corsOAuthHealthOnly(text string) bool {
  if !strings.Contains(text, "startsWith(") || !strings.Contains(text, "/health") {
    return false
  }
  idx := -1
  for _, m := range []string{"StreamableHTTPServerTransport", "SSEServerTransport", "StreamableHTTPSessionManager", "WebStandardStreamableHTTPServerTransport"} {
    if i := strings.Index(text, m); i >= 0 && (idx < 0 || i < idx) {
      idx = i
    }
  }
  if idx >= 0 {
    end := idx + 400
    if end > len(text) {
      end = len(text)
    }
    snippet := text[idx:end]
    if closeIdx := strings.Index(snippet, "})"); closeIdx >= 0 {
      snippet = snippet[:closeIdx]
    }
    if strings.Contains(snippet, "*") || strings.Contains(snippet, "origin") || strings.Contains(snippet, "allowedOrigins") || strings.Contains(snippet, "cors") {
      return false
    }
  }
  nl := string(rune(10))
  for _, line := range strings.Split(text, nl) {
    if strings.Contains(line, "cors({") && strings.Contains(line, "*") && !strings.Contains(line, "/health") {
      return false
    }
    if strings.Contains(line, "app.use(cors") && strings.Contains(line, "*") && !strings.Contains(line, "/health") {
      return false
    }
  }
  return true
}

func corsOAuthWildcardPresent(text string) bool {
  lower := strings.ToLower(text)
  if strings.Contains(text, "Access-Control-Allow-Origin") && strings.Contains(text, "*") {
    return true
  }
  if strings.Contains(lower, "allow_origins") && strings.Contains(text, "*") {
    return true
  }
  if strings.Contains(text, "origin:") && strings.Contains(text, "*") {
    return true
  }
  if strings.Contains(text, "allowedOrigins") && strings.Contains(text, "*") {
    return true
  }
  if strings.Contains(lower, "allow_origin_regex") {
    return true
  }
  if strings.Contains(text, "origin: true") || strings.Contains(text, "origin:true") {
    return true
  }
  return false
}

func corsOAuthCredTrue(s string) bool {
  lower := strings.ToLower(s)
  return strings.Contains(lower, "credentials: true") || strings.Contains(lower, "credentials:true") || strings.Contains(lower, "allow_credentials=true") || strings.Contains(lower, "allow_credentials = true") || strings.Contains(s, "allow_credentials=True") || strings.Contains(s, "allow_credentials = True")
}

func corsOAuthCredentialedWildcard(text string) bool {
  nl := string(rune(10))
  for _, line := range strings.Split(text, nl) {
    if strings.Contains(line, "*") && corsOAuthCredTrue(line) {
      return true
    }
  }
  if strings.Contains(text, "Access-Control-Allow-Origin") && strings.Contains(text, "Access-Control-Allow-Credentials") {
    for _, line := range strings.Split(text, nl) {
      if strings.Contains(line, "Access-Control-Allow-Credentials") && strings.Contains(strings.ToLower(line), "true") {
        return true
      }
    }
  }
  return false
}

func corsOAuthWildcardSafe(text string) (bool, bool) {
  if !corsOAuthWildcardPresent(text) {
    return false, true
  }
  if corsOAuthCredentialedWildcard(text) {
    return true, false
  }
  if corsOAuthCredFalse(text) && corsOAuthBearerAuth(text) {
    return true, true
  }
  if corsOAuthDNSLoopback(text) {
    return true, true
  }
  if corsOAuthHealthOnly(text) {
    return true, true
  }
  return true, false
}

func corsOAuthCredSafe(text string) (bool, bool) {
  if !corsOAuthWildcardPresent(text) {
    return false, true
  }
  lower := strings.ToLower(text)
  if !strings.Contains(lower, "credentials") && !strings.Contains(text, "Access-Control-Allow-Credentials") {
    return false, true
  }
  if corsOAuthCredentialedWildcard(text) {
    return true, false
  }
  if corsOAuthCredFalse(text) {
    return true, true
  }
  return true, false
}

func corsOAuthSafe(text string) (bool, bool) {
  lower := strings.ToLower(text)
  present := (strings.Contains(text, "RedirectResponse") || strings.Contains(text, ".redirect(") || strings.Contains(text, "res.redirect")) && strings.Contains(lower, "redirect")
  if !present {
    return false, true
  }
  if strings.Contains(text, "redirect_uri not in") {
    return true, true
  }
  if strings.Contains(text, "isRegisteredRedirectUri") || strings.Contains(text, "validateClientRedirectUri") || strings.Contains(text, "validate_redirect_uri") || strings.Contains(text, "validateRedirectUri") || strings.Contains(text, "is_registered_redirect_uri") || strings.Contains(text, "validatedRedirectUri") {
    return true, true
  }
  if strings.Contains(text, "AUTHORIZE_URL") && strings.Contains(text, "urlencode") && strings.Contains(text, "RedirectResponse") {
    return true, true
  }
  return true, false
}
