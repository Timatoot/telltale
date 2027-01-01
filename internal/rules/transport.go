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
		if t.Kind == model.KindWebSocket {
			ordinal, _ := strconv.Atoi(t.TransportID[strings.LastIndexByte(t.TransportID, '#')+1:])
			if !t.DNSRebindingProtected {
				fp := model.TransportFingerprint(wsMissingOrigin, t.Location.Path, t.Kind, "ws_missing_origin", ordinal)
				f := staticFinding(wsMissingOrigin, "", &t.Location, fp, model.EvidenceItem{Kind: model.EvidenceInferred, Source: model.SourceTreeSitter, Detail: "ws_missing_origin"})
				f.SurfaceID = t.TransportID
				if verify {
					f.DynamicStatus = model.NotApplicable
				}
				findings = append(findings, f)
			}
			continue
		}
		if t.Kind != "sse" && t.Kind != "streamable_http" {
			continue
		}
		ordinal, _ := strconv.Atoi(t.TransportID[strings.LastIndexByte(t.TransportID, '#')+1:])
		emitWithSeverity := func(id, trigger string, severity model.Severity) {
			if _, ok := catalog[id]; !ok {
				return
			}
			fp := model.TransportFingerprint(id, t.Location.Path, t.Kind, trigger, ordinal)
			f := staticFinding(id, "", &t.Location, fp, model.EvidenceItem{Kind: model.EvidenceInferred, Source: model.SourceTreeSitter, Detail: trigger})
			if severity != "" {
				f.Severity = severity
			}
			f.SurfaceID = t.TransportID
			if verify {
				f.DynamicStatus = model.NotApplicable
			}
			findings = append(findings, f)
		}
		emit := func(id, trigger string) {
			emitWithSeverity(id, trigger, "")
		}
		if t.WeakSessionIDGenerator {
			emit(weakSessionID, "weak_session_id_generator")
		}
		if t.SharedServerInstance || t.SharedTransportInstance {
			trigger := "shared_server_instance"
			switch {
			case t.SharedServerInstance && t.SharedTransportInstance:
				trigger = "shared_server_and_transport"
			case t.SharedTransportInstance:
				trigger = "shared_transport_instance"
			}
			emit(sharedServerInstance, trigger)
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
			if !t.AuthDetected && !t.UnmountedHelper {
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
				if !t.AuthDetected && !t.UnmountedHelper {
					trigger := "bind=" + host
					if t.BindHostSource == "env_default" {
						trigger = "bind=env_default:" + host
					}
					emit(unauthExposed, trigger)
				}
			case "localhost", "127.0.0.1", "::1":
				if !t.AuthDetected && !t.UnmountedHelper {
					severity := model.Medium
					if t.DNSRebindingProtected && !t.DNSRebindingDisabledExplicit && !t.WildcardAllowedHosts {
						severity = model.Low
					}
					emitWithSeverity(missingAuth, "missing_auth", severity)
				}
				if dnsTrigger == "" && !t.DNSRebindingProtected {
					emit(dnsRebinding, "missing_host_origin_check")
				}
			default:
				if !t.AuthDetected && !t.UnmountedHelper {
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

type oauthFindingItem struct {
	lang    string
	ruleID  string
	trigger string
	loc     model.Location
	source  model.EvidenceSource
	detail  string
	excerpt string
	trace   []model.Location
}

func oauthIssueItems(issues []model.OAuthIssue, onlyNonOAuthScoped bool) []oauthFindingItem {
	var items []oauthFindingItem
	for _, issue := range issues {
		if onlyNonOAuthScoped && issue.RequiresOAuthScope {
			continue
		}
		if _, ok := lookupRule(issue.RuleID); !ok {
			continue
		}
		lang := issue.Lang
		if lang == "" {
			lang = oauthLangForPath(issue.Location.Path)
		}
		if lang == "" {
			continue
		}
		items = append(items, oauthFindingItem{
			lang:    lang,
			ruleID:  issue.RuleID,
			trigger: issue.Trigger,
			loc:     issue.Location,
			source:  model.SourceTreeSitter,
			detail:  issue.Detail,
			excerpt: issue.Excerpt,
		})
	}
	return items
}

func evaluateOAuthItems(items []oauthFindingItem, verify bool) []model.Finding {
	if len(items) == 0 {
		return nil
	}
	slices.SortFunc(items, func(a, b oauthFindingItem) int {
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
	items = slices.CompactFunc(items, func(a, b oauthFindingItem) bool {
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
		if _, ok := lookupRule(item.ruleID); !ok {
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

	items := oauthIssueItems(configIssues, false)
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
		items = append(items, oauthFindingItem{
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
	return evaluateOAuthItems(items, verify)
}

// EvaluateTransportAuthIssues emits non-OAuth-scoped HTTP/SSE transport
// authentication findings whenever any MCP HTTP/SSE transport is present.
func EvaluateTransportAuthIssues(transports []model.TransportFact, issues []model.OAuthIssue, verify bool) []model.Finding {
	hasHTTP := false
	for _, t := range transports {
		if t.Kind == "sse" || t.Kind == "streamable_http" {
			hasHTTP = true
			break
		}
	}
	if !hasHTTP {
		return nil
	}
	return evaluateOAuthItems(oauthIssueItems(issues, true), verify)
}

const (
	wifSPIFFEInvalid = "AUTH-WIF-SPIFFE-INVALID"
	wifStaticSecret  = "TRANSPORT-WIF-STATIC-SECRET" //nolint:gosec // Static finding rule ID, not a credential.
)

// wifCatalog holds P2 static workload-identity findings separately from the
// frozen Schema 1.2/v7 rule catalog.
var wifCatalog = map[string]rule{
	wifSPIFFEInvalid: {
		model.FamilyAuthSecurity,
		model.Medium,
		"Invalid SPIFFE workload identity URI",
		"A SPIFFE workload identity URI in static configuration violated SEP-1933 syntax, including non-lowercase scheme or trust domain, forbidden userinfo, port, query, fragment, wildcard, or invalid path segments.",
		"Use a canonical spiffe:// URI with a lowercase trust domain of at most 255 characters and an optional workload path that starts with /, has no empty, . or .. segments, no wildcards, and only [A-Za-z0-9._/-] characters.",
		[]string{"CWE-20", "CWE-287"},
	},
	wifStaticSecret: {
		model.FamilyTransportSecurity,
		model.High,
		"Hardcoded WIF or OAuth static secret in configuration",
		"An OAuth or workload identity configuration block embeds a hardcoded literal client_secret, workload_secret, or private_key value instead of reading credentials from the environment or workload identity.",
		"Remove hardcoded secrets from source and configuration, load credentials from environment variables or SPIFFE workload identity federation, and rotate any exposed secret.",
		[]string{"CWE-798"},
	},
}

type staticV13Metadata struct {
	checkID        string
	owasp          []string
	specRefs       []string
	normativeLevel model.NormativeLevel
}

var staticRuleV13Metadata = map[string]staticV13Metadata{
	oauthMissingAudience: {
		owasp:          []string{"MCP07"},
		normativeLevel: model.NormativeMUST,
	},
	oauthQueryToken: {
		owasp:          []string{"MCP01", "MCP07"},
		normativeLevel: model.NormativeMUST,
	},
	authFailOpenSecret: {
		owasp:          []string{"MCP07"},
		normativeLevel: model.NormativeMUST,
	},
	sharedServerInstance: {
		owasp:          []string{"MCP01", "MCP07"},
		normativeLevel: model.NormativeMUST,
	},
	weakSessionID: {
		owasp:          []string{"MCP07"},
		normativeLevel: model.NormativeMUST,
	},
	wsMissingOrigin: {
		owasp:          []string{"MCP07"},
		normativeLevel: model.NormativeMUST,
	},
	oauthConsentCookie: {
		owasp:          []string{"MCP07"},
		normativeLevel: model.NormativeSHOULD,
	},
	samplingOvershare: {
		owasp:          []string{"MCP01", "MCP03"},
		normativeLevel: model.NormativeSHOULD,
	},
	samplingThisServer: {
		owasp:          []string{"MCP01"},
		normativeLevel: model.NormativeSHOULD,
	},
	samplingPromptTaint: {
		owasp:          []string{"MCP03"},
		normativeLevel: model.NormativeMUST,
	},
	samplingUnboundedLoop: {
		owasp:          []string{"MCP05"},
		normativeLevel: model.NormativeSHOULD,
	},
	wifSPIFFEInvalid: {
		checkID:        "AUTH-08",
		owasp:          []string{"MCP07"},
		specRefs:       []string{"SEP-1933"},
		normativeLevel: model.NormativeMUST,
	},
	wifStaticSecret: {
		checkID:        "AUTH-08",
		owasp:          []string{"MCP01", "MCP07"},
		specRefs:       []string{"SEP-1933"},
		normativeLevel: model.NormativeSHOULD,
	},
	StatefulRugPull: {
		checkID:        "DYN-01",
		owasp:          []string{"MCP03", "MCP06"},
		normativeLevel: model.NormativeMUST,
	},
	BehavioralExfil: {
		checkID:        "EVAL-01",
		owasp:          []string{"MCP01", "MCP03"},
		normativeLevel: model.NormativeMUST,
	},
	PoisonServerInstructions: {
		checkID:        "POI-01",
		owasp:          []string{"MCP03", "MCP06"},
		normativeLevel: model.NormativeMUST,
	},
	PoisonPromptTemplate: {
		checkID:        "POI-01",
		owasp:          []string{"MCP03", "MCP06"},
		normativeLevel: model.NormativeMUST,
	},
	chainSharedStateSink: {
		owasp:          []string{"MCP02", "MCP06"},
		normativeLevel: model.NormativeSHOULD,
	},
	chainWriteExec: {
		owasp:          []string{"MCP02", "MCP05"},
		normativeLevel: model.NormativeMUST,
	},
	secretReturnLeak: {
		owasp:          []string{"MCP01"},
		normativeLevel: model.NormativeMUST,
	},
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
