package facts

import (
	"cmp"
	"context"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/Timatoot/telltale/internal/model"
)

// MaxTransportCrossFileDepth caps cross-file app/router/middleware hops.
const MaxTransportCrossFileDepth = 4

// TransportOptions describes literal settings on one declaration, app, or callback.
type TransportOptions struct {
	Host             *string
	HostSource       string
	UnknownHost      bool
	ImplicitNodeHost bool
	Auth             bool
	DNS              bool
	CORS             bool
	ReflectedCORS    bool
	CredentialsCORS  bool
}

// Bind records explicit listener addresses. Multiple incompatible listeners
// cannot supply a single literal bind_host for a transport declaration.
func (o *TransportOptions) Bind(host *string) {
	o.BindWithSource(host, "")
}

// BindWithSource records a listener address with its provenance ("" or "env_default").
func (o *TransportOptions) BindWithSource(host *string, source string) {
	if host == nil {
		o.UnknownHost = true
		o.Host = nil
		o.HostSource = ""
		return
	}
	if o.Host != nil && *o.Host != *host {
		o.UnknownHost = true
	}
	if o.Host == nil || *o.Host != *host || source == "" {
		o.HostSource = source
	}
	o.Host = host
}

func (o *TransportOptions) guards(other TransportOptions) {
	o.Auth = o.Auth || other.Auth
	o.DNS = o.DNS || other.DNS
	o.CORS = o.CORS || other.CORS
	o.ReflectedCORS = o.ReflectedCORS || other.ReflectedCORS
	o.CredentialsCORS = o.CredentialsCORS || other.CredentialsCORS
}

// TransportSymbol identifies a named or default export in another snapshot file.
type TransportSymbol struct {
	File string
	Name string
}

// TransportScopeSummary is the CST-free representation of one local transport scope.
type TransportScopeSummary struct {
	ID                uint32
	Options           TransportOptions
	IsExpressOrNode   bool
	Parents           []uint32
	Middleware        []uint32
	ParentImports     []TransportSymbol
	MiddlewareImports []TransportSymbol
}

// TransportExportEdge maps an exported symbol to a local scope or re-export target.
type TransportExportEdge struct {
	Name      string
	LocalID   uint32
	IsFactory bool
	ReExport  TransportSymbol
}

// TransportMountEdge records a cross-file listener or router/sub-app mount
// targeting an imported symbol from a local parent scope.
type TransportMountEdge struct {
	Target   TransportSymbol
	ParentID uint32
}

// TransportSiteSummary is a CST-free transport declaration within a module.
type TransportSiteSummary struct {
	ScopeID uint32
	Kind    string
	Loc     model.Location
}

// TransportModuleSummary captures one file's transport graph without retaining any CST nodes.
type TransportModuleSummary struct {
	Path    string
	Lang    string
	Scopes  []TransportScopeSummary
	Exports map[string]TransportExportEdge
	Mounts  []TransportMountEdge
	Sites   []TransportSiteSummary
}

type transportScope struct {
	TransportOptions
	isExpressOrNode   bool
	parents           []uintptr
	middleware        []uintptr
	parentImports     []TransportSymbol
	middlewareImports []TransportSymbol
}

type transportSite struct {
	id   uintptr
	kind string
	loc  model.Location
}

type transportExport struct {
	id        uintptr
	isFactory bool
	reExport  TransportSymbol
}

type transportMount struct {
	target   TransportSymbol
	parentID uintptr
}

// TransportIndex is local to one parsed file. CST identities associate a
// declaration with its listener and installed middleware, in either source order.
type TransportIndex struct {
	scopes     map[uintptr]*transportScope
	scopeOrder []uintptr
	sites      []transportSite
	exports    map[string]transportExport
	mounts     []transportMount
}

func (t *TransportIndex) scope(id uintptr) *transportScope {
	if t.scopes == nil {
		t.scopes = make(map[uintptr]*transportScope)
	}
	if t.scopes[id] == nil {
		t.scopes[id] = new(transportScope)
		t.scopeOrder = append(t.scopeOrder, id)
	}
	return t.scopes[id]
}

func (t *TransportIndex) Options(id uintptr) *TransportOptions { return &t.scope(id).TransportOptions }

// HasScope reports whether id is a recorded transport, app, router, or middleware scope.
func (t *TransportIndex) HasScope(id uintptr) bool {
	return id != 0 && t.scopes[id] != nil
}

func (t *TransportIndex) MarkExpressOrNode(id uintptr) {
	if id != 0 {
		t.scope(id).isExpressOrNode = true
	}
}

func (t *TransportIndex) Inherit(id, parent uintptr) {
	if id != 0 && parent != 0 && id != parent {
		s := t.scope(id)
		s.parents = append(s.parents, parent)
	}
}

func (t *TransportIndex) Middleware(id, handler uintptr) {
	if id != 0 && handler != 0 {
		s := t.scope(id)
		s.middleware = append(s.middleware, handler)
	}
}

func (t *TransportIndex) InheritImport(id uintptr, target TransportSymbol) {
	if id != 0 && target.File != "" && target.Name != "" {
		s := t.scope(id)
		s.parentImports = append(s.parentImports, target)
	}
}

func (t *TransportIndex) MiddlewareImport(id uintptr, target TransportSymbol) {
	if id != 0 && target.File != "" && target.Name != "" {
		s := t.scope(id)
		s.middlewareImports = append(s.middlewareImports, target)
	}
}

func (t *TransportIndex) Export(name string, id uintptr, isFactory bool) {
	if name == "" || id == 0 {
		return
	}
	if t.exports == nil {
		t.exports = make(map[string]transportExport)
	}
	t.scope(id)
	t.exports[name] = transportExport{id: id, isFactory: isFactory}
}

func (t *TransportIndex) ReExport(name string, target TransportSymbol) {
	if name == "" || target.File == "" || target.Name == "" {
		return
	}
	if t.exports == nil {
		t.exports = make(map[string]transportExport)
	}
	t.exports[name] = transportExport{reExport: target}
}

func (t *TransportIndex) MountImport(target TransportSymbol, parentID uintptr) {
	if target.File == "" || target.Name == "" || parentID == 0 {
		return
	}
	t.scope(parentID)
	t.mounts = append(t.mounts, transportMount{target: target, parentID: parentID})
}

func (t *TransportIndex) Declare(id uintptr, kind string, loc model.Location) {
	t.sites = append(t.sites, transportSite{id, kind, loc})
}

// ExportSummary freezes the file-local transport graph into a deterministic, CST-free summary.
func (t *TransportIndex) ExportSummary(path, lang string) TransportModuleSummary {
	idMap := make(map[uintptr]uint32, len(t.scopeOrder))
	for i, ptr := range t.scopeOrder {
		idMap[ptr] = uint32(i + 1) //nolint:gosec // Bounded by in-file AST nodes (< 16 MiB file cap).
	}
	scopes := make([]TransportScopeSummary, len(t.scopeOrder))
	for i, ptr := range t.scopeOrder {
		s := t.scopes[ptr]
		summary := TransportScopeSummary{
			ID:                uint32(i + 1), //nolint:gosec // Bounded by in-file AST nodes.
			Options:           s.TransportOptions,
			IsExpressOrNode:   s.isExpressOrNode,
			ParentImports:     slices.Clone(s.parentImports),
			MiddlewareImports: slices.Clone(s.middlewareImports),
		}
		if len(s.parents) > 0 {
			summary.Parents = make([]uint32, 0, len(s.parents))
			for _, p := range s.parents {
				if pid := idMap[p]; pid != 0 {
					summary.Parents = append(summary.Parents, pid)
				}
			}
		}
		if len(s.middleware) > 0 {
			summary.Middleware = make([]uint32, 0, len(s.middleware))
			for _, m := range s.middleware {
				if mid := idMap[m]; mid != 0 {
					summary.Middleware = append(summary.Middleware, mid)
				}
			}
		}
		scopes[i] = summary
	}
	var exports map[string]TransportExportEdge
	if len(t.exports) > 0 {
		exports = make(map[string]TransportExportEdge, len(t.exports))
		for name, exp := range t.exports {
			exports[name] = TransportExportEdge{
				Name:      name,
				LocalID:   idMap[exp.id],
				IsFactory: exp.isFactory,
				ReExport:  exp.reExport,
			}
		}
	}
	var mounts []TransportMountEdge
	if len(t.mounts) > 0 {
		mounts = make([]TransportMountEdge, 0, len(t.mounts))
		for _, m := range t.mounts {
			if pid := idMap[m.parentID]; pid != 0 {
				mounts = append(mounts, TransportMountEdge{Target: m.target, ParentID: pid})
			}
		}
	}
	var sites []TransportSiteSummary
	if len(t.sites) > 0 {
		sites = make([]TransportSiteSummary, 0, len(t.sites))
		for _, site := range t.sites {
			sites = append(sites, TransportSiteSummary{
				ScopeID: idMap[site.id],
				Kind:    site.kind,
				Loc:     site.loc,
			})
		}
	}
	return TransportModuleSummary{
		Path:    path,
		Lang:    lang,
		Scopes:  scopes,
		Exports: exports,
		Mounts:  mounts,
		Sites:   sites,
	}
}

// Finish resolves a single file's transport graph without cross-file summaries.
func (t *TransportIndex) Finish(ctx context.Context, lang string, remaining *int) []model.TransportFact {
	var path string
	if len(t.sites) > 0 {
		path = t.sites[0].loc.Path
	}
	return LinkTransports(ctx, []TransportModuleSummary{t.ExportSummary(path, lang)}, remaining)
}

type scopeRef struct {
	file string
	id   uint32
}

// LinkTransports resolves single-file and cross-file transport graphs deterministically
// up to MaxTransportCrossFileDepth hops, isolating distinct apps and factories.
func LinkTransports(ctx context.Context, summaries []TransportModuleSummary, remaining *int) []model.TransportFact {
	if len(summaries) == 0 {
		return nil
	}
	byFile := make(map[string]*TransportModuleSummary, len(summaries))
	for i := range summaries {
		byFile[summaries[i].Path] = &summaries[i]
	}

	resolveExport := func(sym TransportSymbol) (scopeRef, bool, bool) {
		cur := sym
		var visited [MaxTransportCrossFileDepth + 1]TransportSymbol
		for step := 0; step <= MaxTransportCrossFileDepth; step++ {
			if cur.File == "" || cur.Name == "" {
				return scopeRef{}, false, false
			}
			for j := range step {
				if visited[j] == cur {
					return scopeRef{}, false, false
				}
			}
			visited[step] = cur
			mod := byFile[cur.File]
			if mod == nil {
				return scopeRef{}, false, false
			}
			exp, ok := mod.Exports[cur.Name]
			if !ok {
				return scopeRef{}, false, false
			}
			if exp.LocalID != 0 {
				return scopeRef{file: mod.Path, id: exp.LocalID}, exp.IsFactory, true
			}
			cur = exp.ReExport
		}
		return scopeRef{}, false, false
	}

	// Build incoming mount edges in deterministic sorted file order.
	sortedIdx := make([]int, len(summaries))
	for i := range sortedIdx {
		sortedIdx[i] = i
	}
	slices.SortFunc(sortedIdx, func(a, b int) int {
		return cmp.Compare(summaries[a].Path, summaries[b].Path)
	})
	incomingMounts := make(map[scopeRef][]scopeRef)
	for _, idx := range sortedIdx {
		mod := &summaries[idx]
		for _, m := range mod.Mounts {
			if target, _, ok := resolveExport(m.Target); ok {
				incomingMounts[target] = append(incomingMounts[target], scopeRef{file: mod.Path, id: m.ParentID})
			}
		}
	}
	for target, parents := range incomingMounts {
		slices.SortFunc(parents, func(a, b scopeRef) int {
			return cmp.Or(cmp.Compare(a.file, b.file), cmp.Compare(a.id, b.id))
		})
		incomingMounts[target] = slices.Compact(parents)
	}

	scopeAt := func(ref scopeRef) *TransportScopeSummary {
		mod := byFile[ref.file]
		if mod == nil || ref.id == 0 || int(ref.id) > len(mod.Scopes) {
			return nil
		}
		return &mod.Scopes[ref.id-1]
	}

	type visitItem struct {
		ref             scopeRef
		depth           int
		middlewareOnly  bool
		enteredByImport bool
	}

	var out []model.TransportFact
	for i := range summaries {
		mod := &summaries[i]
		if len(mod.Sites) == 0 {
			continue
		}
		counts := make(map[string]int)
		for _, site := range mod.Sites {
			loc, kind := site.Loc, site.Kind
			counts[kind]++
			fact := model.TransportFact{
				Kind:        kind,
				Location:    loc,
				TransportID: model.TransportIDForLanguage(mod.Lang, loc.Path, kind, counts[kind]),
			}
			*remaining -= 192 + len(fact.TransportID)
			if *remaining < 0 || ctx.Err() != nil {
				return nil
			}
			if kind != "stdio" {
				var options TransportOptions
				siteRef := scopeRef{file: mod.Path, id: site.ScopeID}
				direct := scopeAt(siteRef)
				override := direct != nil && (direct.Options.Host != nil || direct.Options.UnknownHost)
				isExpressOrNode := false
				implicitNodeHostSeen := false

				seenFull := make(map[scopeRef]int)
				seenGuard := make(map[scopeRef]bool)
				queue := []visitItem{{ref: siteRef, depth: 0}}
				for len(queue) > 0 {
					item := queue[0]
					queue = queue[1:]
					if item.middlewareOnly {
						if seenGuard[item.ref] {
							continue
						}
						seenGuard[item.ref] = true
					} else {
						if prevDepth, ok := seenFull[item.ref]; ok && prevDepth <= item.depth {
							continue
						}
						seenFull[item.ref] = item.depth
					}
					sc := scopeAt(item.ref)
					if sc == nil {
						continue
					}
					*remaining -= 1 + len(sc.Parents) + len(sc.Middleware) + len(sc.ParentImports) + len(sc.MiddlewareImports)
					if *remaining < 0 || ctx.Err() != nil {
						return nil
					}
					options.guards(sc.Options)

					if item.middlewareOnly {
						for _, mid := range sc.Middleware {
							queue = append(queue, visitItem{ref: scopeRef{file: item.ref.file, id: mid}, depth: item.depth, middlewareOnly: true})
						}
						if item.depth < MaxTransportCrossFileDepth {
							for _, sym := range sc.MiddlewareImports {
								if target, _, ok := resolveExport(sym); ok {
									queue = append(queue, visitItem{ref: target, depth: item.depth + 1, middlewareOnly: true})
								}
							}
						}
						continue
					}

					if sc.IsExpressOrNode {
						isExpressOrNode = true
					}
					if !override || item.ref == siteRef {
						options.UnknownHost = options.UnknownHost || sc.Options.UnknownHost
						if sc.Options.Host != nil {
							if options.Host != nil && *options.Host != *sc.Options.Host {
								options.UnknownHost = true
							}
							if options.Host == nil || *options.Host != *sc.Options.Host || sc.Options.HostSource == "" {
								options.HostSource = sc.Options.HostSource
							}
							options.Host = sc.Options.Host
						}
						if sc.Options.ImplicitNodeHost {
							implicitNodeHostSeen = true
						}
					}

					for _, pid := range sc.Parents {
						queue = append(queue, visitItem{ref: scopeRef{file: item.ref.file, id: pid}, depth: item.depth})
					}
					for _, mid := range sc.Middleware {
						queue = append(queue, visitItem{ref: scopeRef{file: item.ref.file, id: mid}, depth: item.depth, middlewareOnly: true})
					}
					if item.depth < MaxTransportCrossFileDepth {
						for _, sym := range sc.ParentImports {
							if target, isFactory, ok := resolveExport(sym); ok {
								queue = append(queue, visitItem{ref: target, depth: item.depth + 1, enteredByImport: isFactory})
							}
						}
						for _, sym := range sc.MiddlewareImports {
							if target, _, ok := resolveExport(sym); ok {
								queue = append(queue, visitItem{ref: target, depth: item.depth + 1, middlewareOnly: true})
							}
						}
						if !item.enteredByImport {
							for _, mp := range incomingMounts[item.ref] {
								queue = append(queue, visitItem{ref: mp, depth: item.depth + 1})
							}
						}
					}
				}

				if !override && !options.UnknownHost && options.Host == nil && implicitNodeHostSeen && isExpressOrNode {
					options.Host = new("::")
				}
				fact.BindHostUnresolved = options.UnknownHost
				if !options.UnknownHost && options.Host != nil {
					*remaining -= len(*options.Host)
					if *remaining < 0 || ctx.Err() != nil {
						return nil
					}
					fact.BindHost = options.Host
					fact.BindHostSource = options.HostSource
				}
				fact.AuthDetected = options.Auth
				fact.DNSRebindingProtected = options.DNS
				fact.WildcardCORS = options.CORS
				fact.ReflectedCORS = options.ReflectedCORS
				fact.CredentialsCORS = options.CredentialsCORS
			}
			out = append(out, fact)
		}
	}
	return out
}

// IsPermissiveOriginRegex reports whether a regex matches arbitrary origins.
func IsPermissiveOriginRegex(pattern string) bool {
	p := strings.TrimSpace(pattern)
	p = strings.TrimPrefix(p, "^")
	p = strings.TrimSuffix(p, "$")
	switch p {
	case ".*", ".+", `[\s\S]*`, `[\s\S]+`,
		"https?://.*", "https?://.+", "https?://[^/]*", "https?://[^/]+",
		"http://.*", "https://.*", ".*:.*":
		return true
	default:
		return false
	}
}

// IsWildcardRedirectURI reports whether an OAuth redirect_uri entry permits arbitrary hosts.
func IsWildcardRedirectURI(raw string) bool {
	s := strings.TrimSpace(raw)
	switch strings.ToLower(s) {
	case "*", "http://*", "https://*", "http://*/*", "https://*/*":
		return true
	}
	return IsPermissiveOriginRegex(s)
}

// IsNonLoopbackHTTPURL reports whether raw is a plaintext http:// URL targeting a
// non-loopback host. Loopback URLs (localhost, 127.0.0.0/8, ::1) are exempt per RFC 8252.
func IsNonLoopbackHTTPURL(raw string) bool {
	s := strings.TrimSpace(raw)
	if len(s) < len("http://a") || !strings.EqualFold(s[:7], "http://") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "http") || u.Host == "" {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" || host == "localhost" {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.IsLoopback() {
		return false
	}
	return true
}

// IsOAuthDiscoveryRoute reports whether a literal string declares an MCP OAuth metadata endpoint.
func IsOAuthDiscoveryRoute(raw string) bool {
	return strings.Contains(raw, "/.well-known/oauth-protected-resource") ||
		strings.Contains(raw, "/.well-known/oauth-authorization-server")
}
