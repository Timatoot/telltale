package facts

import (
	"cmp"
	"context"
	"maps"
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
	FrameworkDefaultDNS      bool
	DNSDisabled              bool
	Host                     *string
	HostSource               string
	UnknownHost              bool
	ImplicitNodeHost         bool
	DefaultLoopback          bool
	Auth                     bool
	AuthStreamableHTTPOnly   bool
	CustomStreamableHTTPPath bool
	DNS                      bool
	ExplicitHostOrigin       bool
	WildcardAllowedHosts     bool
	CORS                     bool
	ReflectedCORS            bool
	CredentialsCORS          bool
	SharedServerInstance     bool
	SharedTransportInstance  bool
	WeakSessionIDGenerator   bool
	HelperOnly               bool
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
	o.AuthStreamableHTTPOnly = o.AuthStreamableHTTPOnly || other.AuthStreamableHTTPOnly
	o.CustomStreamableHTTPPath = o.CustomStreamableHTTPPath || other.CustomStreamableHTTPPath
	o.DNS = o.DNS || other.DNS
	o.exposure(other)
	o.FrameworkDefaultDNS = o.FrameworkDefaultDNS || other.FrameworkDefaultDNS
	o.DNSDisabled = o.DNSDisabled || other.DNSDisabled
	o.ExplicitHostOrigin = o.ExplicitHostOrigin || other.ExplicitHostOrigin
	o.WildcardAllowedHosts = o.WildcardAllowedHosts || other.WildcardAllowedHosts
	o.SharedServerInstance = o.SharedServerInstance || other.SharedServerInstance
	o.SharedTransportInstance = o.SharedTransportInstance || other.SharedTransportInstance
	o.WeakSessionIDGenerator = o.WeakSessionIDGenerator || other.WeakSessionIDGenerator
}

func (o *TransportOptions) exposure(other TransportOptions) {
	o.CORS = o.CORS || other.CORS
	o.ReflectedCORS = o.ReflectedCORS || other.ReflectedCORS
	o.CredentialsCORS = o.CredentialsCORS || (other.CredentialsCORS && (other.CORS || other.ReflectedCORS))
}

// TransportSymbol identifies a named or default export in another snapshot file.
type TransportSymbol struct {
	File string
	Name string
}

// TransportPredicateRef records a predicate call awaiting cross-file proof.
type TransportPredicateRef struct {
	Target  TransportSymbol
	Awaited bool
}

// TransportScopeSummary is the CST-free representation of one local transport scope.
type TransportScopeSummary struct {
	ID                  uint32
	Options             TransportOptions
	IsExpressOrNode     bool
	RouteMount          bool
	Parents             []uint32
	ExposureParents     []uint32
	MountParents        []uint32
	Middleware          []uint32
	ParentImports       []TransportSymbol
	MiddlewareImports   []TransportSymbol
	MiddlewareCalls     []TransportSymbol
	AuthPredicates      []TransportPredicateRef
	LocalhostGuards     []TransportSymbol
	LocalhostGuardCalls []TransportSymbol
}

// TransportExportEdge maps an exported symbol to a local scope or re-export target.
type TransportExportEdge struct {
	Name                  string
	LocalID               uint32
	IsFactory             bool
	IsWrapper             bool
	AuthMiddleware        bool
	AuthMiddlewareFactory bool
	AuthPredicate         bool
	AuthPredicateAsync    bool
	LocalhostGuard        bool
	ReExport              TransportSymbol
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
	Path     string
	Lang     string
	Scopes   []TransportScopeSummary
	Exports  map[string]TransportExportEdge
	Mounts   []TransportMountEdge
	Wrappers []TransportWrapperEdge
	Sites    []TransportSiteSummary
}

type transportScope struct {
	TransportOptions
	isExpressOrNode     bool
	routeMount          bool
	parents             []uintptr
	exposureParents     []uintptr
	mountParents        []uintptr
	middleware          []uintptr
	parentImports       []TransportSymbol
	middlewareImports   []TransportSymbol
	middlewareCalls     []TransportSymbol
	authPredicates      []TransportPredicateRef
	localhostGuards     []TransportSymbol
	localhostGuardCalls []TransportSymbol
}

type transportSite struct {
	id   uintptr
	kind string
	loc  model.Location
}

type TransportWrapperEdge struct {
	Target        TransportSymbol
	AppID, CallID uint32
}

type transportWrapper struct {
	target        TransportSymbol
	appID, callID uintptr
}

type transportExport struct {
	id                    uintptr
	isFactory             bool
	isWrapper             bool
	authMiddleware        bool
	authMiddlewareFactory bool
	authPredicate         bool
	authPredicateAsync    bool
	localhostGuard        bool
	reExport              TransportSymbol
}

type transportMount struct {
	target   TransportSymbol
	parentID uintptr
}

// TransportIndex is local to one parsed file. CST identities associate a
// declaration with its listener and installed middleware, in either source order.
type TransportIndex struct {
	scopes        map[uintptr]*transportScope
	scopeOrder    []uintptr
	nextSynthetic uintptr
	sites         []transportSite
	exports       map[string]transportExport
	mounts        []transportMount
	wrappers      []transportWrapper
	linked        map[uintptr]bool
}

// NewScope allocates a synthetic scope ID distinct from Tree-sitter node addresses.
func (t *TransportIndex) NewScope() uintptr {
	t.nextSynthetic++
	id := (^uintptr(0)) - t.nextSynthetic
	t.scope(id)
	return id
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

// MarkRouteMount records that id is an application route or middleware mount.
func (t *TransportIndex) MarkRouteMount(id uintptr) {
	if id != 0 {
		t.scope(id).routeMount = true
	}
}

// AuthPredicateImport defers a predicate proof until cross-file linking.
func (t *TransportIndex) AuthPredicateImport(id uintptr, target TransportSymbol, awaited bool) {
	if id != 0 && target.File != "" && target.Name != "" {
		s := t.scope(id)
		s.authPredicates = append(s.authPredicates, TransportPredicateRef{Target: target, Awaited: awaited})
	}
}

// LocalhostGuardImport defers a localhost host/origin guard proof until linking.
func (t *TransportIndex) LocalhostGuardImport(id uintptr, target TransportSymbol) {
	if id != 0 && target.File != "" && target.Name != "" {
		s := t.scope(id)
		s.localhostGuards = append(s.localhostGuards, target)
	}
}

// LocalhostGuardCall defers a localhost host/origin guard factory call proof until linking.
func (t *TransportIndex) LocalhostGuardCall(id uintptr, target TransportSymbol) {
	if id != 0 && target.File != "" && target.Name != "" {
		s := t.scope(id)
		s.localhostGuardCalls = append(s.localhostGuardCalls, target)
	}
}

func (t *TransportIndex) markLinked(id uintptr) {
	if id == 0 {
		return
	}
	if t.linked == nil {
		t.linked = make(map[uintptr]bool)
	}
	t.linked[id] = true
}

// IsLinked reports whether id participated in any transport edge.
func (t *TransportIndex) IsLinked(id uintptr) bool {
	return id != 0 && t.linked[id]
}

func (t *TransportIndex) Inherit(id, parent uintptr) {
	if id != 0 && parent != 0 && id != parent {
		t.markLinked(id)
		t.markLinked(parent)
		s := t.scope(id)
		s.parents = append(s.parents, parent)
	}
}

// InheritExposureOnly propagates CORS exposure attributes without inheriting
// security guards such as authentication or host/origin protection.
func (t *TransportIndex) InheritExposureOnly(id, parent uintptr) {
	if id != 0 && parent != 0 && id != parent {
		t.markLinked(id)
		t.markLinked(parent)
		s := t.scope(id)
		s.exposureParents = append(s.exposureParents, parent)
	}
}

func (t *TransportIndex) Middleware(id, handler uintptr) {
	if id != 0 && handler != 0 {
		t.markLinked(id)
		t.markLinked(handler)
		s := t.scope(id)
		s.middleware = append(s.middleware, handler)
	}
}

// Mount records an alternative parent chain for a locally shared handler/router.
func (t *TransportIndex) Mount(id, parent uintptr) {
	if id != 0 && parent != 0 && id != parent {
		t.markLinked(id)
		t.markLinked(parent)
		t.scope(parent)
		s := t.scope(id)
		s.mountParents = append(s.mountParents, parent)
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

// MiddlewareCall records an imported middleware factory invoked at the mount site.
func (t *TransportIndex) MiddlewareCall(id uintptr, target TransportSymbol) {
	if id != 0 && target.File != "" && target.Name != "" {
		s := t.scope(id)
		s.middlewareCalls = append(s.middlewareCalls, target)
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

// MarkWrapper marks a proven single-parameter app wrapper export.
func (t *TransportIndex) MarkWrapper(name string) {
	exp := t.exports[name]
	exp.isWrapper = true
	t.exports[name] = exp
}

// MarkAuthMiddleware marks a proven exported HTTP auth middleware function.
func (t *TransportIndex) MarkAuthMiddleware(name string) {
	exp := t.exports[name]
	exp.authMiddleware = true
	t.exports[name] = exp
}

// MarkAuthMiddlewareFactory marks a proven exported factory returning auth middleware.
func (t *TransportIndex) MarkAuthMiddlewareFactory(name string) {
	exp := t.exports[name]
	exp.authMiddlewareFactory = true
	t.exports[name] = exp
}

// MarkAuthPredicate marks a proven exported request-auth predicate function.
func (t *TransportIndex) MarkAuthPredicate(name string, async bool) {
	exp := t.exports[name]
	exp.authPredicate = true
	exp.authPredicateAsync = async
	t.exports[name] = exp
}

// MarkLocalhostGuard marks a proven exported localhost host/origin guard helper.
func (t *TransportIndex) MarkLocalhostGuard(name string) {
	exp := t.exports[name]
	exp.localhostGuard = true
	t.exports[name] = exp
}

// WrapImport defers an app-to-wrapper mount until the callee proves forwarding.
func (t *TransportIndex) WrapImport(target TransportSymbol, appID, callID uintptr) {
	if target.File == "" || appID == 0 || callID == 0 || appID == callID {
		return
	}
	t.scope(appID)
	t.scope(callID)
	t.wrappers = append(t.wrappers, transportWrapper{target, appID, callID})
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

// MarkSharedServer records a module-scoped or imported MCP server reused across requests.
func (t *TransportIndex) MarkSharedServer(id uintptr) {
	if id != 0 {
		t.Options(id).SharedServerInstance = true
	}
}

// MarkSharedTransport records a module-scoped or imported HTTP/SSE transport reused across requests.
func (t *TransportIndex) MarkSharedTransport(id uintptr) {
	if id != 0 {
		t.Options(id).SharedTransportInstance = true
	}
}

// MarkWildcardAllowedHosts applies a file-level CLI wildcard to every declared transport.
func (t *TransportIndex) MarkWildcardAllowedHosts() {
	for _, site := range t.sites {
		if site.id != 0 {
			t.Options(site.id).WildcardAllowedHosts = true
		}
	}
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
			ID:                  uint32(i + 1), //nolint:gosec // Bounded by in-file AST nodes.
			Options:             s.TransportOptions,
			IsExpressOrNode:     s.isExpressOrNode,
			RouteMount:          s.routeMount,
			ParentImports:       slices.Clone(s.parentImports),
			MiddlewareImports:   slices.Clone(s.middlewareImports),
			MiddlewareCalls:     slices.Clone(s.middlewareCalls),
			AuthPredicates:      slices.Clone(s.authPredicates),
			LocalhostGuards:     slices.Clone(s.localhostGuards),
			LocalhostGuardCalls: slices.Clone(s.localhostGuardCalls),
		}
		if len(s.parents) > 0 {
			summary.Parents = make([]uint32, 0, len(s.parents))
			for _, p := range s.parents {
				if pid := idMap[p]; pid != 0 {
					summary.Parents = append(summary.Parents, pid)
				}
			}
		}
		if len(s.exposureParents) > 0 {
			summary.ExposureParents = make([]uint32, 0, len(s.exposureParents))
			for _, p := range s.exposureParents {
				if pid := idMap[p]; pid != 0 {
					summary.ExposureParents = append(summary.ExposureParents, pid)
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
		for _, p := range s.mountParents {
			if pid := idMap[p]; pid != 0 {
				summary.MountParents = append(summary.MountParents, pid)
			}
		}
		scopes[i] = summary
	}
	var exports map[string]TransportExportEdge
	if len(t.exports) > 0 {
		exports = make(map[string]TransportExportEdge, len(t.exports))
		for _, name := range slices.Sorted(maps.Keys(t.exports)) {
			exp := t.exports[name]
			exports[name] = TransportExportEdge{
				Name:                  name,
				LocalID:               idMap[exp.id],
				IsFactory:             exp.isFactory,
				IsWrapper:             exp.isWrapper,
				AuthMiddleware:        exp.authMiddleware,
				AuthMiddlewareFactory: exp.authMiddlewareFactory,
				AuthPredicate:         exp.authPredicate,
				AuthPredicateAsync:    exp.authPredicateAsync,
				LocalhostGuard:        exp.localhostGuard,
				ReExport:              exp.reExport,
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
	var wrappers []TransportWrapperEdge
	for _, w := range t.wrappers {
		wrappers = append(wrappers, TransportWrapperEdge{Target: w.target, AppID: idMap[w.appID], CallID: idMap[w.callID]})
	}
	return TransportModuleSummary{
		Path:     path,
		Lang:     lang,
		Scopes:   scopes,
		Exports:  exports,
		Mounts:   mounts,
		Wrappers: wrappers,
		Sites:    sites,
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

func compareScopeRef(a, b scopeRef) int {
	return cmp.Or(cmp.Compare(a.file, b.file), cmp.Compare(a.id, b.id))
}

// IsLoopbackHost reports whether host is a loopback address or hostname,
// matching localhost (case-insensitive, optional trailing dot), 127.0.0.0/8,
// and ::1 (with optional IPv6 brackets).
func IsLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if h == "localhost" || h == "::1" {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil && addr.IsLoopback() {
		return true
	}
	return false
}

func isLoopbackEffectiveHost(host *string, defaultLoopback bool) bool {
	if host == nil {
		return defaultLoopback
	}
	return IsLoopbackHost(*host)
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

	resolveExportEdge := func(sym TransportSymbol) (scopeRef, TransportExportEdge, bool) {
		cur := sym
		var visited [MaxTransportCrossFileDepth + 1]TransportSymbol
		for step := 0; step <= MaxTransportCrossFileDepth; step++ {
			if cur.File == "" || cur.Name == "" {
				return scopeRef{}, TransportExportEdge{}, false
			}
			for j := range step {
				if visited[j] == cur {
					return scopeRef{}, TransportExportEdge{}, false
				}
			}
			visited[step] = cur
			mod := byFile[cur.File]
			if mod == nil {
				return scopeRef{}, TransportExportEdge{}, false
			}
			exp, ok := mod.Exports[cur.Name]
			if !ok {
				return scopeRef{}, TransportExportEdge{}, false
			}
			if exp.LocalID != 0 {
				return scopeRef{file: mod.Path, id: exp.LocalID}, exp, true
			}
			cur = exp.ReExport
		}
		return scopeRef{}, TransportExportEdge{}, false
	}
	resolveExport := func(sym TransportSymbol) (scopeRef, bool, bool) {
		ref, exp, ok := resolveExportEdge(sym)
		return ref, exp.IsFactory, ok
	}

	// Build incoming mount edges in deterministic sorted file order.
	sortedIdx := make([]int, len(summaries))
	for i := range sortedIdx {
		sortedIdx[i] = i
	}
	slices.SortFunc(sortedIdx, func(a, b int) int {
		return cmp.Compare(summaries[a].Path, summaries[b].Path)
	})
	provenWrappers := make(map[scopeRef]bool)
	for _, idx := range sortedIdx {
		mod := &summaries[idx]
		for _, name := range slices.Sorted(maps.Keys(mod.Exports)) {
			exp := mod.Exports[name]
			if exp.IsWrapper {
				provenWrappers[scopeRef{mod.Path, exp.LocalID}] = true
			}
		}
	}
	incomingMounts := make(map[scopeRef][]scopeRef)
	for _, idx := range sortedIdx {
		mod := &summaries[idx]
		for _, sc := range mod.Scopes {
			for _, parent := range sc.MountParents {
				target := scopeRef{file: mod.Path, id: sc.ID}
				incomingMounts[target] = append(incomingMounts[target], scopeRef{file: mod.Path, id: parent})
			}
		}
		for _, w := range mod.Wrappers {
			if target, _, ok := resolveExport(w.Target); ok && provenWrappers[target] {
				app := scopeRef{mod.Path, w.AppID}
				incomingMounts[app] = append(incomingMounts[app], scopeRef{mod.Path, w.CallID})
			}
		}
		for _, m := range mod.Mounts {
			if target, _, ok := resolveExport(m.Target); ok {
				incomingMounts[target] = append(incomingMounts[target], scopeRef{file: mod.Path, id: m.ParentID})
			}
		}
	}
	for _, target := range slices.SortedFunc(maps.Keys(incomingMounts), compareScopeRef) {
		parents := incomingMounts[target]
		slices.SortFunc(parents, compareScopeRef)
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
		exposureOnly    bool
	}

	var checkLocalhostGuard func(sym TransportSymbol, factoryCall bool, depth int) bool
	checkLocalhostGuard = func(sym TransportSymbol, factoryCall bool, depth int) bool {
		if depth > MaxTransportCrossFileDepth || *remaining < 0 || ctx.Err() != nil {
			return false
		}
		*remaining -= 16
		targetRef, exp, ok := resolveExportEdge(sym)
		if !ok {
			return false
		}
		if factoryCall {
			if !exp.IsFactory {
				return false
			}
		} else {
			if exp.LocalhostGuard {
				return true
			}
			if exp.IsFactory {
				return false
			}
		}
		targetSc := scopeAt(targetRef)
		if targetSc == nil {
			return false
		}
		if targetSc.Options.DNS && targetSc.Options.ExplicitHostOrigin {
			return true
		}
		for _, inner := range targetSc.LocalhostGuards {
			if checkLocalhostGuard(inner, false, depth+1) {
				return true
			}
		}
		for _, inner := range targetSc.LocalhostGuardCalls {
			if checkLocalhostGuard(inner, true, depth+1) {
				return true
			}
		}
		return false
	}

	var out []model.TransportFact
	for i := range summaries {
		mod := &summaries[i]
		if len(mod.Sites) == 0 {
			continue
		}
		counts := make(map[string]int)
		for _, site := range mod.Sites {
			choices := []map[scopeRef]scopeRef{{}}
			for len(choices) > 0 {
				selected := choices[0]
				choices = choices[1:]
				split := false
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
					helperOnly := direct != nil && direct.Options.HelperOnly
					mounted := false
					isExpressOrNode := false
					implicitNodeHostSeen := false
					defaultLoopbackSeen := false

					type fullVisit struct {
						ref             scopeRef
						enteredByImport bool
						exposureOnly    bool
					}
					type guardVisit struct {
						ref          scopeRef
						exposureOnly bool
					}
					seenFull := make(map[fullVisit]int)
					seenGuard := make(map[guardVisit]bool)
					queue := []visitItem{{ref: siteRef, depth: 0}}
					enqueueMiddleware := func(sc *TransportScopeSummary, item visitItem) {
						for _, mid := range sc.Middleware {
							queue = append(queue, visitItem{ref: scopeRef{file: item.ref.file, id: mid}, depth: item.depth, middlewareOnly: true, exposureOnly: item.exposureOnly})
						}
						if item.depth >= MaxTransportCrossFileDepth {
							return
						}
						for _, sym := range sc.MiddlewareImports {
							if !item.exposureOnly {
								if _, exp, ok := resolveExportEdge(sym); ok && exp.AuthMiddleware {
									options.Auth = true
								}
							}
							if target, _, ok := resolveExport(sym); ok {
								queue = append(queue, visitItem{ref: target, depth: item.depth + 1, middlewareOnly: true, exposureOnly: item.exposureOnly})
							}
						}
						for _, sym := range sc.MiddlewareCalls {
							if !item.exposureOnly {
								if _, exp, ok := resolveExportEdge(sym); ok && exp.AuthMiddlewareFactory {
									options.Auth = true
								}
							}
							if target, _, ok := resolveExport(sym); ok {
								queue = append(queue, visitItem{ref: target, depth: item.depth + 1, middlewareOnly: true, exposureOnly: item.exposureOnly})
							}
						}
					}
					for len(queue) > 0 {
						item := queue[0]
						queue = queue[1:]
						if item.middlewareOnly {
							gkey := guardVisit{item.ref, item.exposureOnly}
							if seenGuard[gkey] {
								continue
							}
							seenGuard[gkey] = true
						} else {
							key := fullVisit{item.ref, item.enteredByImport, item.exposureOnly}
							if prevDepth, ok := seenFull[key]; ok && prevDepth <= item.depth {
								continue
							}
							seenFull[key] = item.depth
						}
						sc := scopeAt(item.ref)
						if sc == nil {
							continue
						}
						*remaining -= 1 + len(sc.Parents) + len(sc.ExposureParents) + len(sc.MountParents) + len(sc.Middleware) + len(sc.ParentImports) + len(sc.MiddlewareImports) + len(sc.MiddlewareCalls) + len(sc.AuthPredicates) + len(sc.LocalhostGuards) + len(sc.LocalhostGuardCalls)
						if *remaining < 0 || ctx.Err() != nil {
							return nil
						}
						if item.exposureOnly {
							options.exposure(sc.Options)
						} else {
							if sc.RouteMount || sc.Options.DefaultLoopback || sc.Options.Host != nil || sc.Options.UnknownHost || sc.Options.ImplicitNodeHost {
								mounted = true
							}
							options.guards(sc.Options)
							if item.depth < MaxTransportCrossFileDepth {
								for _, pred := range sc.AuthPredicates {
									if _, exp, ok := resolveExportEdge(pred.Target); ok && exp.AuthPredicate && (!exp.AuthPredicateAsync || pred.Awaited) {
										options.Auth = true
									}
								}
								for _, sym := range sc.LocalhostGuards {
									if checkLocalhostGuard(sym, false, item.depth+1) {
										options.DNS = true
										options.ExplicitHostOrigin = true
									}
								}
								for _, sym := range sc.LocalhostGuardCalls {
									if checkLocalhostGuard(sym, true, item.depth+1) {
										options.DNS = true
										options.ExplicitHostOrigin = true
									}
								}
							}
						}

						if item.middlewareOnly {
							enqueueMiddleware(sc, item)
							continue
						}

						if !item.exposureOnly {
							defaultLoopbackSeen = defaultLoopbackSeen || sc.Options.DefaultLoopback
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
						}

						for _, pid := range sc.Parents {
							queue = append(queue, visitItem{ref: scopeRef{file: item.ref.file, id: pid}, depth: item.depth, enteredByImport: item.enteredByImport, exposureOnly: item.exposureOnly})
						}
						for _, pid := range sc.ExposureParents {
							queue = append(queue, visitItem{ref: scopeRef{file: item.ref.file, id: pid}, depth: item.depth, enteredByImport: item.enteredByImport, exposureOnly: true})
						}
						enqueueMiddleware(sc, item)
						if item.depth < MaxTransportCrossFileDepth {
							for _, sym := range sc.ParentImports {
								if target, isFactory, ok := resolveExport(sym); ok {
									queue = append(queue, visitItem{ref: target, depth: item.depth + 1, enteredByImport: isFactory, exposureOnly: item.exposureOnly})
								}
							}
						}
						if !item.exposureOnly && !item.enteredByImport {
							parents := incomingMounts[item.ref]
							if item.depth == MaxTransportCrossFileDepth {
								parents = nil
								for _, parent := range incomingMounts[item.ref] {
									if parent.file == item.ref.file {
										parents = append(parents, parent)
									}
								}
							}
							chosen, decided := selected[item.ref]
							if len(parents) > 1 && !decided {
								for _, mp := range parents {
									*remaining -= 64 * (len(selected) + 1)
									if *remaining < 0 || ctx.Err() != nil {
										return nil
									}
									branch := maps.Clone(selected)
									branch[item.ref] = mp
									choices = append(choices, branch)
								}
								split = true
								break
							}
							for _, mp := range parents {
								if decided && mp != chosen {
									continue
								}
								depth := item.depth
								if mp.file != item.ref.file {
									depth++
								}
								queue = append(queue, visitItem{ref: mp, depth: depth})
							}
						}
					}

					if split {
						counts[kind]--
						continue
					}
					if !override && !options.UnknownHost && options.Host == nil && implicitNodeHostSeen && isExpressOrNode {
						options.Host = new("::")
					}
					fact.UnmountedHelper = helperOnly && !mounted
					fact.BindHostUnresolved = options.UnknownHost || (options.Host == nil && !defaultLoopbackSeen)
					if !options.UnknownHost && options.Host != nil {
						*remaining -= len(*options.Host)
						if *remaining < 0 || ctx.Err() != nil {
							return nil
						}
						fact.BindHost = options.Host
						fact.BindHostSource = options.HostSource
					}
					fact.AuthDetected = options.Auth || (options.AuthStreamableHTTPOnly && kind == "streamable_http" && !options.CustomStreamableHTTPPath)
					fact.DNSRebindingProtected = options.DNS || (options.FrameworkDefaultDNS && !options.DNSDisabled && !options.UnknownHost && options.HostSource == "" && kind == "streamable_http" && isLoopbackEffectiveHost(options.Host, defaultLoopbackSeen))
					fact.DNSRebindingDisabledExplicit = options.DNSDisabled
					fact.WildcardAllowedHosts = options.WildcardAllowedHosts
					fact.ExplicitHostOrigin = options.ExplicitHostOrigin
					fact.WildcardCORS = options.CORS
					fact.ReflectedCORS = options.ReflectedCORS
					fact.CredentialsCORS = options.CredentialsCORS
					fact.SharedServerInstance = options.SharedServerInstance
					fact.SharedTransportInstance = options.SharedTransportInstance
					fact.WeakSessionIDGenerator = options.WeakSessionIDGenerator
				}
				out = append(out, fact)
			}
		}
	}
	return out
}

// PathPrefixCovers reports whether target is at or below prefix on a segment
// boundary. The root covers every absolute path; /mcp covers /mcp/v1 but
// /mcp2 and /health do not cover /mcp.
func PathPrefixCovers(prefix, target string) bool {
	if !strings.HasPrefix(prefix, "/") || !strings.HasPrefix(target, "/") {
		return false
	}
	p := strings.TrimRight(prefix, "/")
	if p == "" {
		return true
	}
	t := target
	if len(t) > 1 {
		t = strings.TrimRight(t, "/")
	}
	return t == p || strings.HasPrefix(t, p+"/")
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
	if u, err := url.Parse(s); err == nil && (u.Scheme == "http" || u.Scheme == "https") && strings.HasPrefix(u.Hostname(), "*.") {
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
