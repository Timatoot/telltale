package rules

import (
	"cmp"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

// EvaluateTransports reports configuration evidence on HTTP/SSE MCP surfaces.
func EvaluateTransports(transports []model.TransportFact, verify bool) []model.Finding {
	var findings []model.Finding
	for _, t := range transports {
		if t.Kind != "sse" && t.Kind != "streamable_http" {
			continue
		}
		ordinal, _ := strconv.Atoi(t.TransportID[strings.LastIndexByte(t.TransportID, '#')+1:])
		emit := func(id, trigger string) {
			if _, ok := catalog[id]; !ok {
				return
			}
			fp := model.TransportFingerprint(id, t.Location.Path, t.Kind, trigger, ordinal)
			f := staticFinding(id, "", &t.Location, fp, model.EvidenceItem{Kind: model.EvidenceInferred, Source: model.SourceTreeSitter, Detail: trigger})
			f.SurfaceID = t.TransportID
			if verify {
				f.DynamicStatus = model.NotApplicable
			}
			findings = append(findings, f)
		}
		dnsTrigger := ""
		switch {
		case t.DNSRebindingDisabledExplicit:
			dnsTrigger = "dns_rebinding_disabled"
		case t.WildcardAllowedHosts:
			dnsTrigger = "wildcard_allowed_hosts"
		}
		emitDNS := func() {
			if dnsTrigger != "" {
				emit(dnsRebinding, dnsTrigger)
			}
		}
		if t.BindHostUnresolved {
			if !t.AuthDetected {
				emit(missingAuth, "missing_auth")
			}
			emitDNS()
		} else {
			host := "localhost"
			if t.BindHost != nil {
				host = *t.BindHost
			}
			canonical := strings.ToLower(strings.TrimSuffix(host, "."))
			canonical = strings.TrimPrefix(strings.TrimSuffix(canonical, "]"), "[")
			if addr, err := netip.ParseAddr(canonical); err == nil && addr.IsLoopback() {
				canonical = "localhost"
			}
			switch canonical {
			case "", "0.0.0.0", "::":
				if !t.AuthDetected {
					trigger := "bind=" + host
					if t.BindHostSource == "env_default" {
						trigger = "bind=env_default:" + host
					}
					emit(unauthExposed, trigger)
				}
			case "localhost", "127.0.0.1", "::1":
				if !t.AuthDetected {
					emit(missingAuth, "missing_auth")
				}
				if dnsTrigger == "" && !t.DNSRebindingProtected {
					emit(dnsRebinding, "missing_host_origin_check")
				}
			default:
				if !t.AuthDetected {
					emit(missingAuth, "missing_auth")
				}
			}
			emitDNS()
		}
		permissiveCORS := t.WildcardCORS || t.ReflectedCORS
		if permissiveCORS && t.CredentialsCORS {
			emit(corsCredentials, "cors_credentials")
		} else if permissiveCORS && (!t.DNSRebindingProtected || !t.ExplicitHostOrigin) {
			if t.WildcardCORS {
				emit(wildcardCORS, "cors=*")
			} else {
				emit(wildcardCORS, "cors=reflected")
			}
		}
	}
	return findings
}

// EvaluateOAuth emits static OAuth security findings strictly when the repository
// exposes an HTTP/SSE MCP transport or explicit MCP OAuth SDK/discovery markers.
func EvaluateOAuth(transports []model.TransportFact, oauthScopeDetected bool, configIssues []model.OAuthIssue, matches []opengrep.SinkMatch, verify bool) []model.Finding {
	inScope := oauthScopeDetected
	if !inScope {
		for _, t := range transports {
			if t.Kind == "sse" || t.Kind == "streamable_http" {
				inScope = true
				break
			}
		}
	}
	if !inScope {
		return nil
	}

	type oauthItem struct {
		lang    string
		ruleID  string
		trigger string
		loc     model.Location
		source  model.EvidenceSource
		detail  string
		excerpt string
		trace   []model.Location
	}

	var items []oauthItem
	for _, issue := range configIssues {
		if _, ok := catalog[issue.RuleID]; !ok {
			continue
		}
		lang := issue.Lang
		if lang == "" {
			lang = oauthLangForPath(issue.Location.Path)
		}
		if lang == "" {
			continue
		}
		items = append(items, oauthItem{
			lang:    lang,
			ruleID:  issue.RuleID,
			trigger: issue.Trigger,
			loc:     issue.Location,
			source:  model.SourceTreeSitter,
			detail:  issue.Detail,
			excerpt: issue.Excerpt,
		})
	}
	for _, m := range matches {
		if !m.IsOAuthRule() {
			continue
		}
		lang := oauthLangForPath(m.Span.Path)
		if lang == "" {
			continue
		}
		var ruleID, trigger string
		switch m.RuleID {
		case "oauth-open-redirect":
			ruleID, trigger = oauthOpenRedirect, "oauth_open_redirect"
		case "oauth-token-passthrough":
			ruleID, trigger = oauthTokenPassthrough, "oauth_token_passthrough"
		default:
			continue
		}
		items = append(items, oauthItem{
			lang:    lang,
			ruleID:  ruleID,
			trigger: trigger,
			loc:     m.Span,
			source:  model.SourceOpengrep,
			detail:  trigger,
			excerpt: m.TaintedParameter,
			trace:   m.TaintTrace,
		})
	}
	if len(items) == 0 {
		return nil
	}

	slices.SortFunc(items, func(a, b oauthItem) int {
		return cmp.Or(
			cmp.Compare(a.loc.Path, b.loc.Path),
			cmp.Compare(a.loc.StartLine, b.loc.StartLine),
			cmp.Compare(a.loc.StartColumn, b.loc.StartColumn),
			cmp.Compare(a.loc.EndLine, b.loc.EndLine),
			cmp.Compare(a.loc.EndColumn, b.loc.EndColumn),
			cmp.Compare(a.ruleID, b.ruleID),
			cmp.Compare(a.trigger, b.trigger),
			cmp.Compare(a.source, b.source),
			cmp.Compare(a.detail, b.detail),
			cmp.Compare(a.excerpt, b.excerpt),
		)
	})
	items = slices.CompactFunc(items, func(a, b oauthItem) bool {
		return a.ruleID == b.ruleID &&
			a.trigger == b.trigger &&
			a.loc == b.loc &&
			a.source == b.source
	})

	type ordinalKey struct {
		path, ruleID, trigger string
	}
	ordinals := make(map[ordinalKey]int)
	surfaceOrdinals := make(map[string]int)
	var findings []model.Finding
	for _, item := range items {
		if _, ok := catalog[item.ruleID]; !ok {
			continue
		}
		okey := ordinalKey{item.loc.Path, item.ruleID, item.trigger}
		ordinals[okey]++
		surfaceOrdinals[item.loc.Path]++

		locCopy := item.loc
		fp := model.OAuthFingerprint(item.ruleID, locCopy.Path, item.trigger, ordinals[okey])
		evidence := []model.EvidenceItem{{
			Kind:            model.EvidenceInferred,
			Source:          item.source,
			Detail:          item.detail,
			RedactedExcerpt: item.excerpt,
		}}
		if len(item.trace) > 0 && item.trace[0].Path != locCopy.Path {
			chain := make([]string, 0, len(item.trace)+1)
			for _, step := range item.trace {
				chain = append(chain, tracePosition(step))
			}
			chain = append(chain, tracePosition(locCopy))
			evidence = append(evidence, model.EvidenceItem{
				Kind:            model.EvidenceInferred,
				Source:          model.SourceOpengrep,
				Detail:          "call_chain",
				RedactedExcerpt: strings.Join(chain, " -> "),
			})
		}
		f := staticFinding(item.ruleID, "", &locCopy, fp, evidence...)
		f.SurfaceID = model.TransportIDForLanguage(item.lang, locCopy.Path, "oauth", surfaceOrdinals[locCopy.Path])
		if verify {
			f.DynamicStatus = model.NotApplicable
		}
		findings = append(findings, f)
	}
	return findings
}

func oauthLangForPath(file string) string {
	switch strings.ToLower(path.Ext(file)) {
	case ".py":
		return model.LangPython
	case ".ts", ".tsx", ".mts", ".cts":
		return model.LangTypeScript
	case ".js", ".jsx", ".mjs", ".cjs":
		return model.LangJavaScript
	default:
		return ""
	}
}
