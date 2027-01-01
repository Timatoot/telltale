// Package typescript extracts MCP tool registrations and handler evidence from snapshot TypeScript and JavaScript.
package typescript

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"iter"
	"maps"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	sitter "github.com/tree-sitter/go-tree-sitter"
	js "github.com/tree-sitter/tree-sitter-javascript/bindings/go"
	ts "github.com/tree-sitter/tree-sitter-typescript/bindings/go"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

const (
	maxConstDepth       = 4
	maxConstStringBytes = 4096
	maxDepth            = 512
	readLimit           = 16 << 20
	fileTimeout         = 5 * time.Second
)

var (
	jsLanguage  = sync.OnceValue(func() *sitter.Language { return sitter.NewLanguage(js.Language()) })
	tsLanguage  = sync.OnceValue(func() *sitter.Language { return sitter.NewLanguage(ts.LanguageTypescript()) })
	tsxLanguage = sync.OnceValue(func() *sitter.Language { return sitter.NewLanguage(ts.LanguageTSX()) })
)

func grammarFor(filename, lang string) *sitter.Language {
	switch lang {
	case model.LangJavaScript:
		return jsLanguage()
	case model.LangTypeScript:
		if path.Ext(filename) == ".tsx" {
			return tsxLanguage()
		}
		return tsLanguage()
	default:
		return nil
	}
}

func loadSnapshotManifests(snap *ingest.Snapshot) (map[string][]byte, error) {
	if snap == nil || snap.Root() == nil || len(snap.ManifestFiles) == 0 {
		return nil, nil
	}
	out := make(map[string][]byte, len(snap.ManifestFiles))
	for _, rel := range snap.ManifestFiles {
		info, err := snap.Root().Lstat(rel)
		if err != nil {
			return nil, fmt.Errorf("stat snapshot manifest %q: %w", rel, err)
		}
		if !info.Mode().IsRegular() || info.Size() > facts.MaxToolManifestBytes {
			continue
		}
		data, err := snap.Root().ReadFile(rel)
		if err != nil {
			return nil, fmt.Errorf("read snapshot manifest %q: %w", rel, err)
		}
		if len(data) <= facts.MaxToolManifestBytes {
			out[rel] = data
		}
	}
	return out, nil
}

// ExtractWithMatches parses each manifest entry once, then links the Go summaries.
func ExtractWithMatches(ctx context.Context, snap *ingest.Snapshot, files []string, matches []opengrep.SinkMatch) (facts.Result, error) {
	manifests, err := loadSnapshotManifests(snap)
	if err != nil {
		return facts.Result{}, err
	}
	return ExtractWithManifests(ctx, snap, files, matches, manifests)
}

// ExtractWithManifests consumes pre-read ManifestFiles bytes under the same
// offline snapshot boundary as source files.
func ExtractWithManifests(ctx context.Context, snap *ingest.Snapshot, files []string, matches []opengrep.SinkMatch, manifests map[string][]byte) (facts.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	modules := make(moduleIndex, len(files))
	for _, filename := range files {
		modules[filename] = nil
	}
	byFile := make(map[string][]opengrep.SinkMatch)
	bySource := make(map[string][]opengrep.SinkMatch)
	sinkFiles := make(map[string]bool)
	hasContractSinks := false
	for _, m := range matches {
		if !m.IsTaintRule() {
			hasContractSinks = true
		}
		byFile[m.Span.Path] = append(byFile[m.Span.Path], m)
		sinkFiles[m.Span.Path] = true
		if m.IsTaintRule() && len(m.TaintTrace) > 0 {
			bySource[m.TaintTrace[0].Path] = append(bySource[m.TaintTrace[0].Path], m)
		}
	}
	parseErrors := make(map[string]string)

	type parsedFile struct {
		summary *moduleSummary
		reason  string
		err     error
	}
	parsed := make([]parsedFile, len(files))
	parseOne := func(p *sitter.Parser, lastGrammar **sitter.Language, idx int) {
		filename := files[idx]
		if err := ctx.Err(); err != nil {
			parsed[idx].err = err
			return
		}
		lang, _ := ingest.LanguageForPath(filename)
		grammar := grammarFor(filename, lang)
		if grammar == nil {
			return
		}
		if *lastGrammar != grammar {
			if err := p.SetLanguage(grammar); err != nil {
				parsed[idx].err = fmt.Errorf("initialize %s grammar: %w", lang, err)
				return
			}
			*lastGrammar = grammar
		}
		data, err := readSource(snap.Root(), filename)
		if err != nil {
			parsed[idx].err = err
			return
		}
		summary := &moduleSummary{
			path:                  filename,
			lang:                  lang,
			remaining:             max(64<<10, 8*len(data)),
			exports:               make(map[string]handlerRef),
			classExports:          make(map[string]classRef),
			instanceExports:       make(map[string]classRef),
			schemaExports:         make(map[string]*schemaExpr),
			schemaTableExports:    make(map[string]schemaTableExport),
			fieldSchemaExports:    make(map[string]fieldSchemaSummary),
			schemaWrapperExports:  make(map[string]bool),
			schemaWrapperImports:  make(map[string]importRef),
			constExports:          make(map[string]*constExpr),
			serverExports:         make(map[string]serverExport),
			fnReturnOrigins:       make(map[uint64]serverOrigin),
			fnReturnConflict:      make(map[uint64]bool),
			fnDeclaredRoles:       make(map[uint64]role),
			classCtors:            make(map[uint64]uint64),
			typedParamSlots:       make(map[serverInstanceKey]propParamSlot),
			pendingToolNames:      make(map[int]*constExpr),
			unresolvedToolNames:   make(map[int]bool),
			targets:               make(map[int]handlerRef),
			pendingSchemas:        make(map[int]pendingSchema),
			listings:              make(map[int]dispatchKey),
			dispatchers:           make(map[serverInstanceKey]handlerRef),
			declaredTypes:         make(map[string]bool),
			wrapperReturnTypeRefs: make(map[uint64]wrapperTypeRef),
		}
		f := sourceFile{
			moduleSummary: summary, path: filename, lang: lang, data: data,
			counts: make(map[string]int), bodies: make(map[uintptr]*handlerBody),
			config: nearestConfig(filename, snap.TSConfigs), modules: modules, raw: byFile[filename], rawBySource: bySource[filename],
			hasContractSinks: hasContractSinks, sinkFiles: sinkFiles, manifests: manifests,
		}
		if reason := f.parse(ctx, p); reason != "" {
			parsed[idx].reason = reason
		} else {
			parsed[idx].summary = summary
		}
	}

	workers := min(runtime.NumCPU(), len(files))
	if workers <= 1 || len(files) < 4 {
		p := sitter.NewParser()
		defer p.Close()
		var lastGrammar *sitter.Language
		for i := range files {
			parseOne(p, &lastGrammar, i)
			if parsed[i].err != nil {
				return facts.Result{}, parsed[i].err
			}
		}
	} else {
		work := make(chan int, len(files))
		for i := range files {
			work <- i
		}
		close(work)
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				p := sitter.NewParser()
				defer p.Close()
				var lastGrammar *sitter.Language
				for idx := range work {
					if ctx.Err() != nil {
						parsed[idx].err = ctx.Err()
						return
					}
					parseOne(p, &lastGrammar, idx)
				}
			}()
		}
		wg.Wait()
	}

	for i, filename := range files {
		if parsed[i].err != nil {
			return facts.Result{}, parsed[i].err
		}
		if parsed[i].reason != "" {
			parseErrors[filename] = parsed[i].reason
		} else if parsed[i].summary != nil {
			modules[filename] = parsed[i].summary
		}
	}
	hasSDK := false
	for _, m := range modules {
		if m != nil {
			for _, indicator := range m.result.MCPIndicators {
				hasSDK = hasSDK || indicator.Registration.Reason == facts.MCPNoTools
			}
		}
	}
	if !hasSDK {
		hasSDK = hasVendoredSDKUsage(files, modules)
	}
	if hasSDK {
		for _, m := range modules {
			if m == nil {
				continue
			}
			m.result.UnresolvedRegistrations = append(m.result.UnresolvedRegistrations, m.receiverGaps...)
		}
	} else {
		for _, m := range modules {
			if m != nil {
				for i := range m.deferredRegs {
					if m.deferredRegs[i].fallbackGap == "unresolved_server_receiver" {
						m.deferredRegs[i].fallbackGap = ""
					}
				}
				for fnID, inner := range m.wrapperInnerRegs {
					if inner.fallbackGap == "unresolved_server_receiver" {
						inner.fallbackGap = ""
						m.wrapperInnerRegs[fnID] = inner
					}
				}
			}
		}
	}
	typedTables := buildTypedWrapperTables(files, modules)
	for _, m := range modules {
		if m != nil {
			m.typedWrapperTables = typedTables
		}
	}
	resolveCrossFileWrapperCalls(files, modules, hasSDK)
	propagateServers(ctx, files, modules)
	globalDispatchers, globalReaders, globalLists := buildGlobalDispatchMaps(files, modules)
	globalPromptReaders, globalPromptLists := buildGlobalPromptMaps(files, modules)
	for _, filename := range files {
		if m := modules[filename]; m != nil {
			m.pruneCrossFileReaderOnly(globalLists)
			m.resolvePendingListingsAndLoops(modules)
			m.resolvePendingConsts(modules)
			m.resolvePendingParamBranches(modules)
		}
	}
	var result facts.Result
	taintGaps := make(map[string]bool)
	var transportSummaries []facts.TransportModuleSummary
	transportBudget := 0
	for _, filename := range files {
		if err := ctx.Err(); err != nil {
			return facts.Result{}, err
		}
		reason := parseErrors[filename]
		if m := modules[filename]; m != nil {
			if m.link(ctx, modules, globalDispatchers, globalReaders, globalLists, globalPromptReaders, globalPromptLists) {
				result.Merge(m.result)
				transportSummaries = append(transportSummaries, m.transportSummary)
				transportBudget += max(64<<10, m.remaining)
				for path := range m.taintGaps {
					taintGaps[path] = true
				}
				continue
			}
			reason = "resource_limit"
		}
		if reason != "" {
			result.ParseErrors = append(result.ParseErrors, model.ParseError{Path: filename, Engine: string(model.SourceTreeSitter), Reason: reason})
		}
	}
	if len(transportSummaries) > 0 {
		result.Transports = facts.LinkTransports(ctx, transportSummaries, &transportBudget)
		if transportBudget < 0 && ctx.Err() == nil {
			result.ParseErrors = append(result.ParseErrors, model.ParseError{Engine: string(model.SourceTreeSitter), Reason: "resource_limit"})
		}
	}
	for _, filename := range files {
		if taintGaps[filename] {
			result.ParseErrors = append(result.ParseErrors, model.ParseError{Path: filename, Engine: "opengrep", Reason: "unresolved_taint_parameter"})
		}
	}
	deduplicateToolFacts(&result)
	sortTSChainFacts(&result)
	if err := ctx.Err(); err != nil {
		return facts.Result{}, err
	}
	return result, nil
}

type toolDedupKey struct {
	name string
	loc  model.Location
}

type dedupGapKey struct {
	path string
	line int
}

func samePointerLocation(a, b *model.Location) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func sameToolParameters(a, b []model.Parameter) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].TypeUncertain != b[i].TypeUncertain || a[i].Name != b[i].Name ||
			a[i].DeclaredType != b[i].DeclaredType || a[i].DescriptionResolved != b[i].DescriptionResolved {
			return false
		}
		if !samePointerString(a[i].Description, b[i].Description) {
			return false
		}
	}
	return true
}

func samePointerString(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func toolUnresolvedDispatch(t *model.ToolFact, unresolved map[dedupGapKey]bool) bool {
	if t.DeclarationLocation == nil {
		return false
	}
	return unresolved[dedupGapKey{t.DeclarationLocation.Path, t.DeclarationLocation.StartLine}]
}

func sameToolHandlerIdentity(a, b *model.ToolFact, unresolved map[dedupGapKey]bool) bool {
	if a.SourceLocation == nil || b.SourceLocation == nil {
		return a.SourceLocation == nil && b.SourceLocation == nil &&
			toolUnresolvedDispatch(a, unresolved) && toolUnresolvedDispatch(b, unresolved)
	}
	if !samePointerLocation(a.SourceLocation, b.SourceLocation) || !sameToolParameters(a.Parameters, b.Parameters) {
		return false
	}
	aUnresolved := toolUnresolvedDispatch(a, unresolved) &&
		a.DeclarationLocation != nil && *a.SourceLocation == *a.DeclarationLocation
	bUnresolved := toolUnresolvedDispatch(b, unresolved) &&
		b.DeclarationLocation != nil && *b.SourceLocation == *b.DeclarationLocation
	return aUnresolved == bUnresolved
}

func sameSinkMatch(a, b opengrep.SinkMatch) bool {
	if a.RuleID != b.RuleID || a.Span != b.Span || a.TaintedParameter != b.TaintedParameter ||
		a.PathValueSpan != b.PathValueSpan || a.ToolID != b.ToolID || a.SurfaceID != b.SurfaceID ||
		a.InterfileAttributed != b.InterfileAttributed || a.HandlerSpan != b.HandlerSpan ||
		a.NormalizedCallee != b.NormalizedCallee || a.BinaryHint != b.BinaryHint ||
		a.GuardReason != b.GuardReason || a.CallSpan != b.CallSpan ||
		a.ContractReadOnlySafe != b.ContractReadOnlySafe || a.ContractNonDestructive != b.ContractNonDestructive ||
		a.ContractIdempotentInit != b.ContractIdempotentInit || a.ContractUnreachableNetwork != b.ContractUnreachableNetwork {
		return false
	}
	return slices.Equal(a.TaintTrace, b.TaintTrace) && slices.Equal(a.SourceCalls, b.SourceCalls) &&
		slices.Equal(a.SinkParams, b.SinkParams) && slices.Equal(a.CallChain, b.CallChain)
}

func deduplicateToolFacts(result *facts.Result) {
	if result == nil || len(result.Tools) == 0 {
		return
	}
	unresolved := make(map[dedupGapKey]bool)
	for _, gap := range result.UnresolvedRegistrations {
		if gap.Reason == "unresolved_dispatch" {
			unresolved[dedupGapKey{gap.Path, gap.Line}] = true
		}
	}
	type toolGroup struct {
		indices []int
	}
	groups := make(map[toolDedupKey]*toolGroup)
	var keyOrder []toolDedupKey
	for i := range result.Tools {
		t := &result.Tools[i]
		if t.DeclarationLocation == nil {
			continue
		}
		key := toolDedupKey{name: t.Name, loc: *t.DeclarationLocation}
		g := groups[key]
		if g == nil {
			g = &toolGroup{}
			groups[key] = g
			keyOrder = append(keyOrder, key)
		}
		g.indices = append(g.indices, i)
	}
	keep := make([]bool, len(result.Tools))
	for i := range keep {
		keep[i] = true
	}
	remapIDs := make(map[string]string)
	dedupMatchIDs := make(map[string]bool)
	collapsedDecls := make(map[dedupGapKey]bool)
	collapsed := false
	for _, key := range keyOrder {
		idxs := groups[key].indices
		if len(idxs) < 2 {
			continue
		}
		used := make([]bool, len(idxs))
		for a := range idxs {
			if used[a] {
				continue
			}
			class := []int{idxs[a]}
			used[a] = true
			for b := a + 1; b < len(idxs); b++ {
				if used[b] {
					continue
				}
				if sameToolHandlerIdentity(&result.Tools[idxs[a]], &result.Tools[idxs[b]], unresolved) {
					class = append(class, idxs[b])
					used[b] = true
				}
			}
			if len(class) < 2 {
				continue
			}
			rep := class[0]
			for _, idx := range class[1:] {
				if result.Tools[idx].ToolID < result.Tools[rep].ToolID ||
					(result.Tools[idx].ToolID == result.Tools[rep].ToolID && idx < rep) {
					rep = idx
				}
			}
			dedupMatchIDs[result.Tools[rep].ToolID] = true
			for _, idx := range class {
				if idx == rep {
					continue
				}
				keep[idx] = false
				collapsed = true
				collapsedDecls[dedupGapKey{result.Tools[idx].DeclarationLocation.Path, result.Tools[idx].DeclarationLocation.StartLine}] = true
				if result.Tools[idx].ToolID != result.Tools[rep].ToolID {
					remapIDs[result.Tools[idx].ToolID] = result.Tools[rep].ToolID
				}
			}
		}
	}
	if !collapsed {
		return
	}
	kept := result.Tools[:0]
	for i := range result.Tools {
		if keep[i] {
			kept = append(kept, result.Tools[i])
		}
	}
	result.Tools = kept

	if len(dedupMatchIDs) > 0 {
		matches := make([]opengrep.SinkMatch, 0, len(result.Matches))
		for _, m := range result.Matches {
			remappedNow := false
			if newID, ok := remapIDs[m.ToolID]; ok {
				m.ToolID = newID
				remappedNow = true
			}
			if newID, ok := remapIDs[m.SurfaceID]; ok {
				m.SurfaceID = newID
				remappedNow = true
			}
			if remappedNow || dedupMatchIDs[m.ToolID] || dedupMatchIDs[m.SurfaceID] {
				dup := false
				for _, existing := range matches {
					if sameSinkMatch(existing, m) {
						dup = true
						break
					}
				}
				if dup {
					continue
				}
			}
			matches = append(matches, m)
		}
		result.Matches = matches
	}

	if len(remapIDs) > 0 {
		for i := range result.StateWrites {
			if newID, ok := remapIDs[result.StateWrites[i].ToolID]; ok {
				result.StateWrites[i].ToolID = newID
			}
		}
		for i := range result.StateReadsToSink {
			if newID, ok := remapIDs[result.StateReadsToSink[i].ToolID]; ok {
				result.StateReadsToSink[i].ToolID = newID
			}
		}
		for i := range result.ToolCapabilities {
			if newID, ok := remapIDs[result.ToolCapabilities[i].ToolID]; ok {
				result.ToolCapabilities[i].ToolID = newID
			}
		}
		descs := make([]model.UnresolvedDescription, 0, len(result.UnresolvedDescriptions))
		seenDesc := make(map[model.UnresolvedDescription]bool)
		for _, d := range result.UnresolvedDescriptions {
			if newID, ok := remapIDs[d.ToolID]; ok {
				d.ToolID = newID
			}
			if !seenDesc[d] {
				seenDesc[d] = true
				descs = append(descs, d)
			}
		}
		result.UnresolvedDescriptions = descs
	}

	if len(collapsedDecls) > 0 {
		regs := make([]model.UnresolvedRegistration, 0, len(result.UnresolvedRegistrations))
		seenGap := make(map[dedupGapKey]bool)
		for _, g := range result.UnresolvedRegistrations {
			if g.Reason == "unresolved_dispatch" {
				key := dedupGapKey{g.Path, g.Line}
				if collapsedDecls[key] {
					if seenGap[key] {
						continue
					}
					seenGap[key] = true
				}
			}
			regs = append(regs, g)
		}
		result.UnresolvedRegistrations = regs
	}
}

func readSource(root *os.Root, path string) ([]byte, error) {
	file, err := root.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open snapshot %q: %w", path, err)
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, readLimit+1))
	if err != nil {
		return nil, fmt.Errorf("read snapshot %q: %w", path, err)
	}
	return data, nil
}

type sourceFile struct {
	rootNode   *sitter.Node
	path, lang string
	data       []byte
	*moduleSummary
	config            *ingest.TSConfigAliases
	modules           moduleIndex
	raw               []opengrep.SinkMatch
	rawBySource       []opengrep.SinkMatch
	hits              map[uintptr][]indexedHit
	exprHits          map[uintptr][]indexedHit
	interfileCallHits map[uintptr][]indexedHit
	bodies            map[uintptr]*handlerBody
	classes           map[uintptr]*classSummary
	serverNewExprs    map[uintptr]bool
	counts            map[string]int
	unnamed           int
	exportsDetached   bool
	// Metadata is read after the walk so a listing callback is interpreted
	// with its own lexical bindings, even when registered by name elsewhere.
	transportMiddleware      map[transportRoute]uintptr
	routeHandlers            map[uintptr]bool
	nodeListeners            map[uintptr]bool
	expressApps              map[uintptr]bool
	expressRouters           map[uintptr]bool
	importTransportProxy     map[importRef]uintptr
	fnTransportReturn        map[uintptr]uintptr
	fnTransportConf          map[uintptr]bool
	authMiddlewareFns        map[uintptr]bool
	authFactoryFns           map[uintptr]bool
	knownAuthFns             map[uintptr]bool
	tsAuthFnNames            map[uintptr]string
	tsReportedJWTFns         map[uintptr]bool
	transportGuarded         map[uintptr][]transportGuardedMiddleware
	transports               facts.TransportIndex
	transportActions         []func()
	transportSharedChecks    []func()
	samplingChecks           []func()
	authRouteHandlers        map[uintptr]bool
	wsCandidates             map[uintptr]*tsWebSocketCandidate
	wsCandidateOrder         []uintptr
	mcpServerSDK             bool
	mcpConnectCalls          bool
	mcpJSONRPC               bool
	cliWildcardAllowedHosts  bool
	urlGuardChecks           []func()
	routerActions            []func()
	resourceIDs              facts.ResourceIDs
	resourceTemplates        map[uintptr]bool
	resourceLists            map[serverInstanceKey]bool
	fnTemplateFragments      map[uintptr][]promptTemplateFragment
	constRefs                map[uintptr]*sitter.Node
	importRefs               map[uintptr]importRef
	nodeHandlers             map[uintptr]handlerRef
	nodeFuncNodes            map[uintptr]*sitter.Node
	zodCalls                 map[uintptr]zodCallInfo
	fromJsonSchemaCalls      map[uintptr]bool
	zodToJsonSchemaCalls     map[uintptr]bool
	objectFreezeCalls        map[uintptr]bool
	mutated                  map[uintptr]bool
	mutatedImports           map[importRef]bool
	blockLists               map[uintptr][]blockListEntry
	programID                uintptr
	writes                   []*sitter.Node
	exportSchemaCandidates   map[string]schemaExportCandidate
	exportConstCandidates    map[string]schemaExportCandidate
	exportWrapperCandidates  map[string]wrapperExportCandidate
	localWrappers            map[uintptr]*localRegWrapper
	localWrapperCalls        []localWrapperCall
	importedWrapperCallNodes []importedWrapperCallNode
	factoryTableReturns      map[uintptr]*factoryTableReturn
	objectScopes             map[uintptr]*scope
	objectTables             map[uintptr]*wrapperTable
	wrapperPropertyCallNodes []wrapperPropertyCallNode
	suppressedRegCalls       map[uintptr]bool
	suppressedWrapperCalls   map[uintptr]bool
	tableExportCandidates    map[string]wrapperTableExportCandidate
	escapedFns               map[uintptr]bool
	mutatedFns               map[uintptr]bool
	registrations            []registration
	factories                map[uintptr]factoryReturn
	instanceIDs              map[uintptr]uint64
	nextInstanceID           uint64
	fnIDs                    map[uintptr]uint64
	nextFnID                 uint64
	classIDs                 map[uintptr]uint64
	nextClassID              uint64
	sdkLine                  int
	wrapperLines             map[string]int
	listLine                 int
	callLine                 int
	callTargets              map[uintptr]*sitter.Node
	methodClass              map[uintptr]uint64
	classValues              map[uint64]*classValueInfo
	newClassCalls            map[uint64][]*sitter.Node
	objectCollectionCalls    map[uintptr]objectCollectionKind
	boundMethodCalls         []boundMethodCall
	fnScopes                 map[uintptr]*scope
	rootScope                *scope
	hasContractSinks         bool
	sinkFiles                map[string]bool
	contractProofs           map[uintptr]*tsContractProof
	contractCallArgs         map[uintptr][]facts.ContractArg
	functionNodes            []*sitter.Node
	mcpHandlerCallbacks      map[uintptr]serverInstanceKey
	manifests                map[string][]byte
	nodeManifests            map[uintptr]manifestNodeRef
	exprManifests            map[uintptr]manifestNodeRef
	mutatedManifests         map[uintptr]bool
	manualListReturns        []manualListReturn
	fallbackParamSlots       map[uintptr]propParamSlot
	localFieldSchemas        map[uintptr]*fieldSchemaSummary
	fieldSchemaBuilding      map[uintptr]bool
	localSchemaWrappers      map[uintptr]bool
	handlerFactoryReturns    map[uintptr]*handlerFactoryReturns
	factoryCandidateFns      map[uint64]*sitter.Node
	nestJSImported           bool
	nestJSSymbols            map[string]string
	nestJSNamespaces         map[string]bool
	instructionCandidates    []instructionCandidate
	nestJSPromptCandidates   []pendingNestJSPrompt
}

func (f *sourceFile) parse(ctx context.Context, p *sitter.Parser) string {
	if len(f.data) > readLimit {
		return "resource_limit"
	}
	if !utf8.Valid(f.data) {
		return "invalid_utf8"
	}
	if bytes.IndexByte(f.data, 0) >= 0 {
		return "nul_byte"
	}
	ctx, cancel := context.WithTimeout(ctx, fileTimeout)
	defer cancel()
	p.SetTimeoutMicros(uint64(fileTimeout / time.Microsecond))
	defer p.Reset()
	budget := readLimit
	tree := p.ParseWith(func(offset int, _ sitter.Point) []byte {
		if offset >= len(f.data) || ctx.Err() != nil || budget < 0 {
			return nil
		}
		chunk := f.data[offset:min(offset+64<<10, len(f.data))]
		budget -= len(chunk)
		if budget < 0 {
			return nil
		}
		return chunk
	}, nil)
	if tree != nil {
		defer tree.Close()
	}
	if budget < 0 {
		return "resource_limit"
	}
	if tree == nil || ctx.Err() != nil {
		return "timeout"
	}
	root := tree.RootNode()
	if root.HasError() {
		return "syntax_error"
	}
	f.programID = root.Id()
	f.rootNode = root
	cursor := root.Walk()
	defer cursor.Close()
	f.indexHits(root)
	if f.hasContractSinks {
		if reason := f.indexContractProvenance(ctx, root); reason != "" {
			return reason
		}
	}
	f.resourceTemplates = make(map[uintptr]bool)
	f.resourceLists = make(map[serverInstanceKey]bool)
	f.resourceReaders = make(map[serverInstanceKey]handlerRef)
	f.promptLists = make(map[serverInstanceKey]bool)
	f.promptReaders = make(map[serverInstanceKey]handlerRef)
	f.pendingPromptNames = make(map[int]*constExpr)
	f.unresolvedPromptNames = make(map[int]bool)
	f.fnTemplateFragments = make(map[uintptr][]promptTemplateFragment)
	f.constRefs = make(map[uintptr]*sitter.Node)
	f.importRefs = make(map[uintptr]importRef)
	f.nodeHandlers = make(map[uintptr]handlerRef)
	f.nodeFuncNodes = make(map[uintptr]*sitter.Node)
	f.zodCalls = make(map[uintptr]zodCallInfo)
	f.fromJsonSchemaCalls = make(map[uintptr]bool)
	f.zodToJsonSchemaCalls = make(map[uintptr]bool)
	f.objectFreezeCalls = make(map[uintptr]bool)
	f.mutated = make(map[uintptr]bool)
	f.mutatedImports = make(map[importRef]bool)
	f.exportSchemaCandidates = make(map[string]schemaExportCandidate)
	f.exportConstCandidates = make(map[string]schemaExportCandidate)
	f.factories = make(map[uintptr]factoryReturn)
	f.classes = make(map[uintptr]*classSummary)
	f.serverNewExprs = make(map[uintptr]bool)
	f.importTransportProxy = make(map[importRef]uintptr)
	f.fnTransportReturn = make(map[uintptr]uintptr)
	f.fnTransportConf = make(map[uintptr]bool)
	f.callTargets = make(map[uintptr]*sitter.Node)
	f.methodClass = make(map[uintptr]uint64)
	f.classValues = make(map[uint64]*classValueInfo)
	f.newClassCalls = make(map[uint64][]*sitter.Node)
	f.objectCollectionCalls = make(map[uintptr]objectCollectionKind)
	f.fnScopes = make(map[uintptr]*scope)
	if reason := f.walk(ctx, cursor, 0, nil, nil); reason != "" {
		return reason
	}
	for _, write := range f.writes {
		if ctx.Err() != nil {
			return "timeout"
		}
		f.invalidateConstant(write)
	}
	f.extractAllTemplateLiterals()
	f.resolveServerInstructions()
	f.resolvePendingNestJSPrompts()
	if f.remaining < 0 {
		return "resource_limit"
	}
	f.processManualListReturns()
	f.finalizeVendoredSDKClasses()
	f.finishMCPIndicators()
	f.detectRegistrationMonkeyPatches()
	f.expandBoundMethodCalls()
	f.materializeConstExports()
	f.materializeFieldSchemaExports()
	f.materializeSchemaWrapperExports()
	f.materializeAnnotationExports()
	f.materializeSchemaExports()
	f.materializeSchemaTableExports()
	f.materializeToolExports()
	f.materializeHandlerMapExports()
	f.handlerObjMutated = f.mutated
	f.objMutatedImports = f.mutatedImports
	f.materializeHandlerObjectExports()
	f.analyzeRegWrappers()
	f.buildWrapperTables()
	f.materializeWrapperExports()
	f.materializeImportedWrapperCalls()
	f.materializeWrapperPropertyCalls()
	f.stageWrapperDataflow()
	if f.remaining < 0 {
		return "resource_limit"
	}
	for _, actions := range [][]func(){f.transportActions, f.urlGuardChecks, f.routerActions} {
		for _, apply := range actions {
			if ctx.Err() != nil {
				return "timeout"
			}
			apply()
			if f.remaining < 0 {
				return "resource_limit"
			}
		}
	}
	for _, apply := range f.transportSharedChecks {
		if ctx.Err() != nil {
			return "timeout"
		}
		apply()
		if f.remaining < 0 {
			return "resource_limit"
		}
	}
	f.transportSharedChecks = nil
	for _, apply := range f.samplingChecks {
		if ctx.Err() != nil {
			return "timeout"
		}
		apply()
		if f.remaining < 0 {
			return "resource_limit"
		}
	}
	f.samplingChecks = nil
	if f.cliWildcardAllowedHosts {
		f.transports.MarkWildcardAllowedHosts()
	}
	f.transportSummary = f.transports.ExportSummary(f.path, f.lang)
	if ctx.Err() != nil {
		return "timeout"
	}
	if f.remaining < 0 {
		return "resource_limit"
	}
	for i, reg := range f.registrations {
		if ctx.Err() != nil {
			return "timeout"
		}
		if reg.call != nil && f.suppressedRegCalls[reg.call.Id()] {
			continue
		}
		switch {
		case reg.wrapperOwnerFnID != 0:
			f.stageWrapperInnerReg(reg)
		case reg.deferred:
			f.extractDeferred(reg, i)
		default:
			f.extractRegistration(reg)
		}
		if f.remaining < 0 {
			return "resource_limit"
		}
	}
	f.expandLocalWrapperCalls()
	f.ftMaterializeFactoryLoopTools()
	if f.remaining < 0 {
		return "resource_limit"
	}
	if ctx.Err() != nil {
		return "timeout"
	}
	if f.isVendoredSDKFile {
		f.receiverGaps = nil
		filtered := f.result.UnresolvedRegistrations[:0]
		for _, gap := range f.result.UnresolvedRegistrations {
			if gap.Reason != "unresolved_server_receiver" {
				filtered = append(filtered, gap)
			}
		}
		f.result.UnresolvedRegistrations = filtered
	}
	if len(f.result.Prompts) > 0 {
		filtered := f.result.MCPIndicators[:0]
		for _, indicator := range f.result.MCPIndicators {
			if indicator.Registration.Reason == facts.MCPNoTools {
				continue
			}
			filtered = append(filtered, indicator)
		}
		f.result.MCPIndicators = filtered
	}
	return ""
}

func kind(n *sitter.Node) string {
	if n == nil {
		return ""
	}
	return n.Kind()
}

func children(n *sitter.Node) iter.Seq[*sitter.Node] {
	return func(yield func(*sitter.Node) bool) {
		if n == nil {
			return
		}
		count := n.NamedChildCount()
		if count == 0 {
			return
		}
		if count <= 4 {
			for i := uint(0); i < count; i++ {
				child := n.NamedChild(i)
				if child != nil && !child.IsExtra() && !yield(child) {
					return
				}
			}
			return
		}
		cursor := n.Walk()
		defer cursor.Close()
		for ok := cursor.GotoFirstChild(); ok; ok = cursor.GotoNextSibling() {
			child := cursor.Node()
			if child.IsNamed() && !child.IsExtra() && !yield(child) {
				return
			}
		}
	}
}

func first(n *sitter.Node) *sitter.Node {
	if n == nil {
		return nil
	}
	count := n.NamedChildCount()
	for i := uint(0); i < count; i++ {
		if child := n.NamedChild(i); child != nil && !child.IsExtra() {
			return child
		}
	}
	return nil
}

func nth(n *sitter.Node, index int) *sitter.Node {
	i := 0
	for child := range children(n) {
		if i == index {
			return child
		}
		i++
	}
	return nil
}

func childCount(n *sitter.Node) int {
	count := 0
	for range children(n) {
		count++
	}
	return count
}

func onlyArgument(args *sitter.Node) *sitter.Node {
	var arg *sitter.Node
	for child := range children(args) {
		if arg != nil {
			return nil
		}
		arg = child
	}
	return arg
}

func (f *sourceFile) text(n *sitter.Node) string {
	if n == nil {
		return ""
	}
	return n.Utf8Text(f.data)
}

func (f *sourceFile) location(n *sitter.Node) *model.Location {
	a, b := n.StartPosition(), n.EndPosition()
	return &model.Location{Path: f.path, StartLine: int(a.Row) + 1, StartColumn: int(a.Column) + 1, EndLine: int(b.Row) + 1, EndColumn: int(b.Column) + 1}
}

type role uint8

const (
	unknown role = iota
	sdkModule
	sdkV2Module
	constructor
	server
	zod
	zodCoerce
	zodIso
	zodNamed
	fromJsonSchemaFn
	zodToJsonSchemaModule
	zodToJsonSchemaFn
	lowModule
	fastModule
	schemaModule
	lowConstructor
	fastConstructor
	lowServer
	fastServer
	listSchema
	callSchema
	resourceTemplate
	listResourcesSchema
	listTemplatesSchema
	readResourceSchema
	listPromptsSchema
	getPromptSchema
)

type binding struct {
	boundMethod        string
	boundRole          role
	header             string
	emptyEnvSecret     bool
	emptyEnvSecretNode *sitter.Node
	queryTokenKey      string
	queryTokenLoc      *model.Location
	transportNode      uintptr
	transportImport    facts.TransportSymbol
	sessionLookup      bool
	stdioTransport     bool
	transportCtor      string
	constant           *sitter.Node
	role               role
	typeRole           role
	handler            *sitter.Node
	instance           serverInstanceKey
	origin             serverOrigin
	tableOrigin        serverOrigin
	tableProp          string
	handlerObj         *handlerObjRef
	initID             uintptr
	objOriginProps     map[string]serverOrigin
	classID            uint64
	classSummary       *classSummary
	instanceClass      classRef
	typeClass          classRef
	ref                importRef
	qualified          string
	importedName       string
	graphOwner         uintptr
	graphSlot          facts.Slot
	srcOwner           uintptr
	srcSlot            facts.Slot
	zodName            string
	paramOwner         uintptr
	public             string
	reqParamsOwner     uintptr
	reqNameOwner       uintptr
	reqURIOwner        uintptr
	reqArgsOwner       uintptr
	reqPos             int
	dispatchLookup     *dispatchLookupBinding
	httpFactory        *sitter.Node
	manifest           *manifestData
	manifestDeclID     uintptr
	mutable            bool
	chainReads         []tsChainStateRef
	chainParam         string
	chainScalar        bool
	chainKnown         bool
	chainContainer     bool
	chainFields        map[string]bool
}

func bindingReqPos(b binding) int {
	if b.reqPos > 0 {
		return b.reqPos
	}
	if b.graphSlot.Position > 0 {
		return b.graphSlot.Position
	}
	return 1
}

type typeBinding struct {
	ctor    role
	modRole role
	ref     importRef
}

type scope struct {
	function           bool
	ownReceiver        bool
	staticReceiver     *scope
	parent             *scope
	names              map[string]binding
	classFields        map[string]binding
	typeAliases        map[string]*sitter.Node
	shadowedTypeParams map[string]bool
	typeImports        map[string]typeBinding
}

func (s *scope) setTypeAlias(name string, decl *sitter.Node) {
	if name == "" {
		return
	}
	if s.typeAliases == nil {
		s.typeAliases = make(map[string]*sitter.Node)
	}
	s.typeAliases[name] = decl
}

func (s *scope) shadowTypeParam(name string) {
	if name == "" {
		return
	}
	if s.shadowedTypeParams == nil {
		s.shadowedTypeParams = make(map[string]bool)
	}
	s.shadowedTypeParams[name] = true
}

func (s *scope) setTypeImport(name string, tb typeBinding) {
	if name == "" {
		return
	}
	if s.typeImports == nil {
		s.typeImports = make(map[string]typeBinding)
	}
	s.typeImports[name] = tb
}

func (f *sourceFile) shadowTypeParameters(n *sitter.Node, env *scope) {
	if n == nil || env == nil {
		return
	}
	tps := n.ChildByFieldName("type_parameters")
	if kind(tps) != "type_parameters" {
		return
	}
	for tp := range children(tps) {
		if tp.Kind() == "type_parameter" {
			if name := tp.ChildByFieldName("name"); name != nil {
				env.shadowTypeParam(f.text(name))
			}
		}
	}
}

func (s *scope) lookup(name string) (binding, bool) {
	for ; s != nil; s = s.parent {
		if b, ok := s.names[name]; ok {
			return b, true
		}
	}
	return binding{}, false
}

func (s *scope) lookupField(name string) binding {
	for ; s != nil; s = s.parent {
		if b, ok := s.classFields[name]; ok {
			return b
		}
		if s.ownReceiver {
			break
		}
	}
	return binding{}
}

func (s *scope) setField(name string, b binding) {
	for ; s != nil; s = s.parent {
		if s.function || s.classFields != nil {
			// A write inside a method shadows the constructor binding for
			// subsequent uses there, including when the new role is unknown.
			if s.classFields == nil {
				s.classFields = make(map[string]binding)
			}
			s.classFields[name] = b
			return
		}
	}
}

func isFunction(n *sitter.Node) bool {
	switch kind(n) {
	case "function_declaration", "function_expression", "arrow_function", "method_definition", "generator_function", "generator_function_declaration":
		return true
	}
	return false
}

func (f *sourceFile) walk(ctx context.Context, c *sitter.TreeCursor, depth int, env *scope, owner *sitter.Node) string {
	if depth > maxDepth {
		return "depth_exceeded"
	}
	if ctx.Err() != nil {
		return "timeout"
	}
	n := c.Node()
	if env != nil && env.staticReceiver != nil && (n.Kind() == "method_definition" || n.Kind() == "public_field_definition" || n.Kind() == "field_definition") && hasToken(n, "static") {
		env = env.staticReceiver
	}
	if hits := f.exprHits[n.Id()]; len(hits) > 0 {
		f.observeExprHits(n, env, owner, hits)
	}
	if n.Kind() == "pair" {
		key := n.ChildByFieldName("key")
		if key != nil && f.text(key) == "verifyAccessToken" {
			if fn := unwrapExpr(n.ChildByFieldName("value")); fn != nil && isFunction(fn) {
				f.tsNameAuthFunction(fn, f.text(key))
			}
		}
	}
	if n.Kind() == "if_statement" {
		f.inspectTSFailOpenGuard(n, owner, env)
	}
	switch n.Kind() {
	case "for_statement", "for_in_statement":
		if n.Kind() == "for_statement" {
			f.inspectTSSamplingLoop(n, env)
		}
		env = &scope{parent: env, names: make(map[string]binding)}
		f.bindPattern(env, n.ChildByFieldName("left"), binding{}, 0)
	case "while_statement":
		f.inspectTSSamplingLoop(n, env)
	case "program", "statement_block":
		env = &scope{parent: env, names: make(map[string]binding)}
		if n.Kind() == "program" {
			f.rootScope = env
		}
		// Function declarations are hoisted. Reserve lexical variable names here
		// too, so a later local declaration shadows an outer SDK binding.
		for stmt := range children(n) {
			if ctx.Err() != nil {
				return "timeout"
			}
			if stmt.Kind() == "export_statement" {
				stmt = stmt.ChildByFieldName("declaration")
			}
			switch kind(stmt) {
			case "import_statement":
				f.bindImport(stmt, env)
			case "function_declaration":
				env.names[f.text(stmt.ChildByFieldName("name"))] = binding{handler: stmt}
				f.factories[stmt.Id()] = factoryReturn{definingScope: env, hoistedConstructor: hoistedConstructor(stmt)}
			case "lexical_declaration", "variable_declaration":
				for decl := range children(stmt) {
					name := decl.ChildByFieldName("name")
					var b binding
					if kind(name) == "identifier" && kind(stmt.ChildByFieldName("kind")) == "const" {
						b.constant = decl.ChildByFieldName("value")
					}
					f.bindPattern(env, name, b, 0)
				}
			case "enum_declaration":
				if name := stmt.ChildByFieldName("name"); name != nil {
					env.names[f.text(name)] = binding{constant: stmt}
				}
			case "type_alias_declaration":
				if name := stmt.ChildByFieldName("name"); name != nil {
					f.noteDeclaredType(f.text(name))
					if stmt.ChildByFieldName("type_parameters") == nil {
						env.setTypeAlias(f.text(name), stmt)
					} else {
						env.setTypeAlias(f.text(name), nil)
					}
				}
			case "interface_declaration":
				if name := stmt.ChildByFieldName("name"); name != nil {
					f.noteDeclaredType(f.text(name))
					env.setTypeAlias(f.text(name), nil)
				}
			case "class_declaration", "abstract_class_declaration":
				if name := stmt.ChildByFieldName("name"); name != nil {
					env.names[f.text(name)] = binding{classID: f.classID(stmt), classSummary: f.getClassSummary(stmt, env)}
					env.setTypeAlias(f.text(name), nil)
				}
			}
		}
	case "class_declaration", "class", "abstract_class_declaration":
		if n.Kind() == "class_declaration" {
			f.recordVendoredSDKClass(n)
		}
		env = &scope{parent: env, names: make(map[string]binding), classFields: make(map[string]binding), ownReceiver: true}
		f.shadowTypeParameters(n, env)
		env.staticReceiver = &scope{parent: env.parent, classFields: make(map[string]binding), ownReceiver: true}
		if f.classExtendsMcpAgent(n, env) {
			env.setField("server", serverRoleBinding(constructor, f.instanceKey(n.Id())))
		}
		f.scanClassFields(n, n.ChildByFieldName("body"), env)
	case "variable_declarator":
		value, name := n.ChildByFieldName("value"), n.ChildByFieldName("name")
		f.inspectWIFBinding(name, value, env)
		if uv := unwrapExpr(value); kind(uv) == "object" {
			f.recordObjectScope(uv, env)
		}
		b := f.value(value, env)
		if owner != nil && value != nil && kind(name) == "identifier" {
			f.annotateTSChainBinding(&b, value, env, owner)
		}
		if owner != nil && value != nil && b.graphOwner == 0 && b.reqArgsOwner == 0 && b.reqURIOwner == 0 && b.reqParamsOwner == 0 && b.paramOwner == 0 && b.srcOwner == 0 {
			if slot, _, ok := f.tsResolveOwnerSlotExpr(value, env, owner); ok {
				b.srcOwner, b.srcSlot = owner.Id(), slot
			}
		}
		b.transportNode = f.transportNode(value, env)
		b.transportImport = f.transportSymbol(value, env)
		f.annotateTransportBinding(&b, value, env)
		if value != nil {
			b.emptyEnvSecret = f.tsEmptyEnvSecret(value, env, 0)
			if b.emptyEnvSecret {
				b.emptyEnvSecretNode = value
			}
			if key, loc := f.tsQueryTokenExpr(value, env, 0); loc != nil {
				b.queryTokenKey, b.queryTokenLoc = key, f.location(loc)
			}
			if kind(name) == "identifier" && f.text(name) == "verifyAccessToken" {
				if fn := unwrapExpr(value); fn != nil && isFunction(fn) {
					f.tsNameAuthFunction(fn, f.text(name))
				}
			}
		}
		if b.transportImport.File != "" && kind(unwrapExpr(value)) == "call_expression" {
			u := unwrapExpr(value)
			b.transportNode = u.Id()
			f.transports.InheritImport(u.Id(), b.transportImport)
		} else if b.ref.file != "" && b.ref.name != "" && b.transportNode == 0 {
			proxyID := f.proxyForImport(b.ref, n.Id())
			b.transportNode = proxyID
			b.transportImport = facts.TransportSymbol{File: b.ref.file, Name: b.ref.name}
			f.transports.InheritImport(proxyID, b.transportImport)
		}
		b.header = f.headerName(value, env, owner)
		b.dispatchLookup = f.observeLookupBinding(value, owner, env)
		b.constant = nil
		prevMutable := b.mutable
		b.mutable = kind(n.Parent().ChildByFieldName("kind")) != "const"
		if prevMutable {
			b.manifest = nil
			b.manifestDeclID = 0
		}
		if value != nil {
			b.initID = value.Id()
		}
		if !b.mutable && kind(name) == "identifier" {
			b.constant = value
			if value != nil {
				if data, ok := f.parseManifestLoader(value); ok {
					b.manifest = data
					b.manifestDeclID = name.Id()
					if f.exprManifests == nil {
						f.exprManifests = make(map[uintptr]manifestNodeRef)
					}
					f.exprManifests[value.Id()] = manifestNodeRef{data: data, declID: name.Id()}
				}
			}
		}
		f.bindPattern(env, name, b, 0)
		if owner != nil && kind(name) == "object_pattern" {
			f.observeASTDestructure(name, b, owner)
		}
	case "identifier", "shorthand_property_identifier":
		b, _ := env.lookup(f.text(n))
		if b.manifest != nil && !b.mutable {
			if f.nodeManifests == nil {
				f.nodeManifests = make(map[uintptr]manifestNodeRef)
			}
			f.nodeManifests[n.Id()] = manifestNodeRef{data: b.manifest, declID: b.manifestDeclID}
		}
		f.observeWrapperEscape(n, b, env)
		if b.ref.file != "" && !b.mutable {
			f.importRefs[n.Id()] = b.ref
		}
		if !b.mutable {
			switch {
			case b.handler != nil:
				f.nodeHandlers[n.Id()] = handlerRef{body: f.body(b.handler)}
				f.nodeFuncNodes[n.Id()] = b.handler
			case b.constant != nil && isFunction(unwrapExpr(b.constant)):
				fnNode := unwrapExpr(b.constant)
				f.nodeHandlers[n.Id()] = handlerRef{body: f.body(fnNode)}
				f.nodeFuncNodes[n.Id()] = fnNode
			case b.handlerObj != nil:
				f.nodeHandlers[n.Id()] = handlerRef{handlerObj: b.handlerObj}
			case b.ref.file != "":
				f.nodeHandlers[n.Id()] = handlerRef{imported: b.ref}
			}
		}
		if b.header != "" && owner != nil {
			f.headerGuard(n, owner, b.header, env)
		}
		if b.queryTokenKey != "" {
			f.inspectTSQueryTokenReference(n, b, env)
		}
		if b.constant != nil {
			// A callback can close over a later outer declaration. An eager
			// initializer cannot read a later declaration in its own block.
			if n.StartByte() >= b.constant.EndByte() || (owner != nil && owner.EndByte() <= b.constant.StartByte()) {
				f.constRefs[n.Id()] = b.constant
			}
		}
	case "update_expression":
		f.recordWrite(n.ChildByFieldName("argument"))
	case "unary_expression":
		if kind(n.ChildByFieldName("operator")) == "delete" {
			f.recordWrite(n.ChildByFieldName("argument"))
		}
	case "binary_expression":
		f.observeFallbackParamBinary(n, env)
	case "assignment_expression", "augmented_assignment_expression":
		f.commonJSExport(n, env)
		left := unwrapExpr(n.ChildByFieldName("left"))
		if n.Kind() == "assignment_expression" {
			f.inspectWIFBinding(left, n.ChildByFieldName("right"), env)
		}
		f.recordTSChainAssignment(left, n.ChildByFieldName("right"), env, owner)
		f.inspectTSConsentCookieAssign(n, left, n.ChildByFieldName("right"), env)
		f.recordWrite(left)
		isField := kind(left) == "member_expression" && kind(unwrapExpr(left.ChildByFieldName("object"))) == "this"
		if !isField && kind(left) != "identifier" {
			break
		}
		value := binding{}
		if n.Kind() == "assignment_expression" {
			value = f.value(n.ChildByFieldName("right"), env)
			if owner != nil && n.ChildByFieldName("right") != nil && value.graphOwner == 0 && value.reqArgsOwner == 0 && value.reqURIOwner == 0 && value.reqParamsOwner == 0 && value.paramOwner == 0 && value.srcOwner == 0 {
				if slot, _, ok := f.tsResolveOwnerSlotExpr(n.ChildByFieldName("right"), env, owner); ok {
					value.srcOwner, value.srcSlot = owner.Id(), slot
				}
			}
			value.transportNode = f.transportNode(n.ChildByFieldName("right"), env)
			value.transportImport = f.transportSymbol(n.ChildByFieldName("right"), env)
			f.annotateTransportBinding(&value, n.ChildByFieldName("right"), env)
			value.header = f.headerName(n.ChildByFieldName("right"), env, owner)
			value.constant = nil
			right := n.ChildByFieldName("right")
			if right != nil {
				value.emptyEnvSecret = f.tsEmptyEnvSecret(right, env, 0)
				if value.emptyEnvSecret {
					value.emptyEnvSecretNode = right
				}
				if key, loc := f.tsQueryTokenExpr(right, env, 0); loc != nil {
					value.queryTokenKey, value.queryTokenLoc = key, f.location(loc)
				}
				if kind(left) == "identifier" && f.text(left) == "verifyAccessToken" {
					if fn := unwrapExpr(right); fn != nil && isFunction(fn) {
						f.tsNameAuthFunction(fn, f.text(left))
					}
				}
				if kind(left) == "identifier" {
					f.annotateTSChainBinding(&value, right, env, owner)
				}
			}
		}
		value.mutable = true
		if isField {
			env.setField(f.text(left.ChildByFieldName("property")), value)
		}
		if kind(left) == "identifier" {
			name := f.text(left)
			if outer, ok := env.lookup(name); ok {
				f.recordFunctionMutation(outer)
			}
			for s := env; s != nil; s = s.parent {
				// A write in a function affects subsequent uses there. Visiting
				// its declaration does not execute that write in the outer scope.
				if _, declared := s.names[name]; declared || s.function {
					s.names[name] = value
					break
				}
			}
		}
	case "member_expression", "subscript_expression":
		if n.Kind() == "member_expression" {
			if b := f.reference(n, env); !b.mutable {
				f.observeWrapperEscape(n, b, env)
				if b.ref.file != "" {
					f.importRefs[n.Id()] = b.ref
				}
				switch {
				case b.handler != nil:
					f.nodeHandlers[n.Id()] = handlerRef{body: f.body(b.handler)}
				case b.handlerObj != nil:
					f.nodeHandlers[n.Id()] = handlerRef{handlerObj: b.handlerObj}
				case b.ref.file != "":
					f.nodeHandlers[n.Id()] = handlerRef{imported: b.ref}
				}
			}
		}
		f.observeASTParamAccess(n, env, owner)
		f.recordTSChainMember(n, env, owner)
		if key := f.headerName(n, env, owner); key != "" {
			f.headerGuard(n, owner, key, env)
		}
		f.inspectTSQueryTokenExtraction(n, env)
	case "new_expression":
		f.inspectWIFCallee(n.ChildByFieldName("constructor"))
		f.transportCall(n, env, owner)
		ctor := f.reference(n.ChildByFieldName("constructor"), env)
		if ctor.role == constructor || ctor.role == lowConstructor {
			f.recordInstructionCandidate(n, env)
		}
		if ctor.role == resourceTemplate {
			f.resourceTemplates[n.Id()] = true
		}
		if isServerCtorRole(ctor.role) || isServerInstanceRole(f.value(n, env).role) {
			f.serverNewExprs[n.Id()] = true
		}
		if ctor.classID != 0 && len(f.newClassCalls[ctor.classID]) < 64 {
			f.remaining -= 8
			f.newClassCalls[ctor.classID] = append(f.newClassCalls[ctor.classID], n)
		}
		f.observeCall(n, env, owner)
		f.observeServerCall(n, env, owner)
	case "return_statement":
		if owner != nil {
			f.recordHandlerFactoryReturn(owner, first(n), env)
			f.factoryReturnValue(owner, first(n), env)
			f.recordFactoryTransportReturn(owner.Id(), first(n), env)
		}
		f.recordManualJSONRPCListReturn(n, env)
	case "object":
		f.deferTransport(func() {
			f.inspectOAuthObject(n)
		})
	case "string", "template_string":
		f.recordDispatchLiteral(n)
		f.inspectWIFString(n)
		if value := f.literal(n); value != nil && facts.IsOAuthDiscoveryRoute(*value) {
			f.result.OAuthScopeDetected = true
		}
		f.observeCLIAllowedHosts(n)
	case "call_expression":
		f.transportCall(n, env, owner)
		f.inspectTSSamplingCall(n, env)
		f.observeTSAuthRouteCall(n, env)
		f.inspectTSConsentCookieCall(n, env)
		fn := n.ChildByFieldName("function")
		f.inspectWIFCallee(fn)
		fnExpr := unwrapExpr(fn)
		f.recordCallTarget(n, fnExpr, env)
		f.observeBoundMethodCall(n, env)
		fnRef := f.reference(fnExpr, env)
		f.inspectTSJWTCall(n, env)
		f.inspectTSBearerCall(n, env, fnRef)
		f.inspectTSQueryTokenExtraction(n, env)
		f.observeCreateMcpHandlerCall(n, fnRef)
		if fnRef.role == zodToJsonSchemaFn || fnRef.role == zodToJsonSchemaModule {
			f.zodToJsonSchemaCalls[n.Id()] = true
		} else if kind(fnExpr) == "identifier" && f.text(fnExpr) == "zodToJsonSchema" {
			if _, declared := env.lookup("zodToJsonSchema"); !declared {
				f.zodToJsonSchemaCalls[n.Id()] = true
			}
		}
		if fnRef.role == fromJsonSchemaFn {
			f.fromJsonSchemaCalls[n.Id()] = true
		}
		if kind(fn) == "import" || (kind(fn) == "identifier" && f.text(fn) == "require") {
			_, shadowed := env.lookup("require")
			if kind(fn) == "import" || !shadowed {
				f.moduleBinding(onlyArgument(n.ChildByFieldName("arguments")))
			}
			if kind(fn) == "identifier" && !shadowed {
				if b := f.reference(n, env); b.ref.file != "" {
					f.importRefs[n.Id()] = b.ref
				}
			}
		}
		if kind(fn) == "member_expression" {
			obj := fn.ChildByFieldName("object")
			receiver := f.reference(obj, env).role
			method := f.text(fn.ChildByFieldName("property"))
			switch {
			case receiver == zod:
				f.zodCalls[n.Id()] = zodCallInfo{method: method, typ: zodTopLevelType(method)}
			case receiver == zodIso && isZodISOMethod(method):
				f.zodCalls[n.Id()] = zodCallInfo{method: method, typ: "string"}
			case receiver == zodCoerce && isZodCoercedScalar(method):
				f.zodCalls[n.Id()] = zodCallInfo{method: method, typ: method}
			}
			switch method {
			case "freeze":
				if kind(obj) == "identifier" && f.text(obj) == "Object" {
					if _, shadowed := env.lookup("Object"); !shadowed {
						f.objectFreezeCalls[n.Id()] = true
					}
				}
			case "entries", "values", "keys":
				if kind(obj) == "identifier" && f.text(obj) == "Object" {
					if _, shadowed := env.lookup("Object"); !shadowed {
						f.objectCollectionCalls[n.Id()] = objectCollectionKind(method)
					}
				}
			case "assign":
				if kind(obj) == "identifier" && f.text(obj) == "Object" {
					if _, shadowed := env.lookup("Object"); !shadowed {
						f.recordWrite(first(n.ChildByFieldName("arguments")))
					}
				}
			case "push", "pop", "splice", "shift", "unshift", "sort", "reverse", "fill", "copyWithin", "set", "delete", "clear":
				f.recordWrite(obj)
			case "addSubnet", "addAddress":
				f.observeBlockListCall(n, obj, method, n.ChildByFieldName("arguments"), env)
			}
		}
		if kind(fn) == "identifier" {
			if b := f.reference(fn, env); b.role == zodNamed && b.zodName != "" {
				f.zodCalls[n.Id()] = zodCallInfo{method: b.zodName, typ: zodTopLevelType(b.zodName)}
			}
		}
		f.observeCall(n, env, owner)
		f.recordTSChainCall(n, env, owner)
		f.observeRouterCall(n, env, owner)
		f.observeServerCall(n, env, owner)
		f.observeWrapperCall(n, env, owner)
		f.observeWrapperPropertyCall(n, env, owner)
		f.observeWrapperDataflowCall(n, env)
		f.registrationCall(n, env, owner)
	default:
		if isFunction(n) || n.Kind() == "catch_clause" {
			if isFunction(n) {
				f.fnScopes[n.Id()] = env
				if len(f.functionNodes) < 8192 {
					f.functionNodes = append(f.functionNodes, n)
				}
			}
			env = &scope{parent: env, names: make(map[string]binding), function: isFunction(n)}
			switch n.Kind() {
			case "function_declaration", "function_expression", "generator_function", "generator_function_declaration":
				env.ownReceiver = true
			case "method_definition":
				env.ownReceiver = kind(n.Parent()) != "class_body"
			}
			if n.Kind() == "function_expression" {
				f.bindPattern(env, n.ChildByFieldName("name"), binding{handler: n}, 0)
			}
			if isFunction(n) {
				f.shadowTypeParameters(n, env)
				f.startFactory(n, env)
			}
			fnID := uint64(0)
			if isFunction(n) {
				fnID = f.fnID(n)
			}
			callbackInstance, mcpCallback := f.mcpHandlerCallbacks[n.Id()]
			pos := 0
			for param := range children(n.ChildByFieldName("parameters")) {
				pb, typeRef := f.parameterTypeBinding(param, env)
				if fnID != 0 {
					f.recordWrapperParamType(param, fnID, pos, env)
				}
				if mcpCallback && pos == 0 && f.mcpHandlerCallbackBindsServer(n, param, pb) {
					pb = serverRoleBinding(constructor, callbackInstance)
					typeRef = importRef{}
				}
				if pb.role == unknown && fnID != 0 {
					pb.origin = serverOrigin{kind: originParam, fnID: fnID, paramIdx: pos}
					if typeRef.file != "" {
						f.remaining -= 48
						f.typedParamTypeRefs = append(f.typedParamTypeRefs, typedParamTypeRef{
							slot:     propParamSlot{file: f.path, fnID: fnID, paramIdx: pos},
							instance: f.instanceKey(param.Id()),
							ref:      typeRef,
						})
					}
				} else if pb.role == lowServer && fnID != 0 {
					f.typedParamSlots[pb.instance] = propParamSlot{file: f.path, fnID: fnID, paramIdx: pos}
				}
				f.bindPattern(env, param, pb, 0)
				pos++
			}
			var singleParamBinding binding
			if fnID != 0 {
				singleParamBinding.origin = serverOrigin{kind: originParam, fnID: fnID, paramIdx: 0}
			}
			if singleParam := n.ChildByFieldName("parameter"); singleParam != nil {
				if fnID != 0 {
					f.recordWrapperParamType(singleParam, fnID, 0, env)
				}
				if mcpCallback && f.mcpHandlerCallbackBindsServer(n, singleParam, binding{}) {
					singleParamBinding = serverRoleBinding(constructor, callbackInstance)
				}
			}
			f.bindPattern(env, n.ChildByFieldName("parameter"), singleParamBinding, 0)
			if isFunction(n) {
				owner = n
				f.bindInputs(env, n)
				if n.Kind() == "arrow_function" {
					if expr := n.ChildByFieldName("body"); kind(expr) != "statement_block" {
						f.recordHandlerFactoryReturn(n, expr, env)
						f.factoryReturnValue(n, expr, env)
						f.recordFactoryTransportReturn(n.Id(), expr, env)
					}
				}
			}
		}
	}
	if f.remaining < 0 {
		return "resource_limit"
	}
	if c.GotoFirstChild() {
		for {
			if reason := f.walk(ctx, c, depth+1, env, owner); reason != "" {
				return reason
			}
			if !c.GotoNextSibling() {
				break
			}
		}
		c.GotoParent()
	}
	switch n.Kind() {
	case "program":
		f.collectExports(n, env)
	case "switch_statement", "if_statement":
		f.dispatch(n, owner, env)
	}
	if n.Kind() == "call_expression" {
		f.observeHostOriginGuardCall(n, env, owner)
	}
	if (n.Kind() == "class_declaration" || n.Kind() == "abstract_class_declaration") && f.nestJSImported {
		f.extractNestJSMCPClass(n, f.nestJSExportDecorators(n), env)
	}
	if isFunction(n) {
		f.analyzeTransportAuthFunction(n, env)
		f.inspectTSVerifyAccessTokenFunction(n, env)
	}
	if f.remaining < 0 {
		return "resource_limit"
	}
	return ""
}

func moduleRole(name *string) role {
	if name == nil {
		return unknown
	}
	raw := *name
	for _, prefix := range []string{"@modelcontextprotocol/server", "@modelcontextprotocol/core", "@modelcontextprotocol/node", "agents/mcp"} {
		if raw == prefix || strings.HasPrefix(raw, prefix+"/") {
			return sdkV2Module
		}
	}
	normalized := raw
	for _, ext := range []string{".js", ".mjs", ".cjs", ".ts"} {
		if strings.HasSuffix(normalized, ext) {
			normalized = strings.TrimSuffix(normalized, ext)
			break
		}
	}
	switch normalized {
	case "@modelcontextprotocol/sdk/server/mcp":
		return sdkModule
	case "@modelcontextprotocol/sdk/server/index":
		return lowModule
	case "@modelcontextprotocol/sdk/server":
		return sdkV2Module
	case "@modelcontextprotocol/sdk/types":
		return schemaModule
	case "@modelcontextprotocol/express":
		return sdkV2Module
	case "fastmcp":
		return fastModule
	case "tmcp":
		return sdkModule
	case "@remote-mcp/server":
		return fastModule
	case "zod", "zod/v3", "zod/v4":
		return zod
	case "zod-to-json-schema":
		return zodToJsonSchemaModule
	}
	if strings.HasPrefix(raw, "zod-to-json-schema/") {
		return zodToJsonSchemaModule
	}
	return unknown
}

func member(module binding, name string) binding {
	if module.role == sdkV2Module {
		switch name {
		case "McpServer", "ResourceTemplate":
			module.role = sdkModule
		case "Server":
			module.role = lowModule
		case "McpAgent":
			field := module.importMember(name)
			field.role = sdkModule
			return field
		case "ListToolsRequestSchema", "CallToolRequestSchema", "ListResourcesRequestSchema", "ListResourceTemplatesRequestSchema", "ReadResourceRequestSchema",
			"ListPromptsRequestSchema", "GetPromptRequestSchema":
			module.role = schemaModule
		}
	}
	if module.paramOwner != 0 && module.public == "" && name == "params" {
		return binding{reqParamsOwner: module.paramOwner, reqPos: 1}
	}
	if module.graphOwner != 0 && module.graphSlot.Field == "" && module.graphSlot.Position >= 1 && name == "params" {
		return binding{reqParamsOwner: module.graphOwner, reqPos: module.graphSlot.Position}
	}
	if reqOwner := requestParamsOwner(module); reqOwner != 0 {
		pos := bindingReqPos(module)
		switch name {
		case "uri":
			return binding{reqURIOwner: reqOwner, reqPos: pos}
		case "name":
			return binding{reqNameOwner: reqOwner, reqPos: pos}
		case "arguments":
			return binding{reqArgsOwner: reqOwner, reqPos: pos}
		}
	}
	if module.reqArgsOwner != 0 {
		return binding{graphOwner: module.reqArgsOwner, graphSlot: facts.Slot{Position: 1, Field: name, Request: true}, reqPos: bindingReqPos(module)}
	}
	switch {
	case module.role == server && name == "server":
		return binding{role: lowServer, instance: module.instance, origin: serverOrigin{kind: originConcrete, role: lowServer, instance: module.instance}}
	case module.role == sdkModule && name == "ResourceTemplate":
		return binding{role: resourceTemplate}
	case module.role == schemaModule && name == "ListResourcesRequestSchema":
		return binding{role: listResourcesSchema}
	case module.role == schemaModule && name == "ListResourceTemplatesRequestSchema":
		return binding{role: listTemplatesSchema}
	case module.role == schemaModule && name == "ReadResourceRequestSchema":
		return binding{role: readResourceSchema}
	case module.role == schemaModule && name == "ListPromptsRequestSchema":
		return binding{role: listPromptsSchema}
	case module.role == schemaModule && name == "GetPromptRequestSchema":
		return binding{role: getPromptSchema}
	case module.role == sdkModule && name == "McpServer":
		return binding{role: constructor, typeRole: constructor}
	case module.role == lowModule && name == "Server":
		return binding{role: lowConstructor, typeRole: lowConstructor}
	case module.role == fastModule && (name == "FastMCP" || name == "MCPRouter"):
		return binding{role: fastConstructor, typeRole: fastConstructor}
	case module.role == schemaModule && name == "ListToolsRequestSchema":
		return binding{role: listSchema}
	case module.role == schemaModule && name == "CallToolRequestSchema":
		return binding{role: callSchema}
	case module.role == zod && name == "z":
		return binding{role: zod}
	case module.role == zod && name == "coerce":
		return binding{role: zodCoerce}
	case module.role == zod && name == "iso":
		return binding{role: zodIso}
	case module.role == zod && isZodNamedConstructor(name):
		return binding{role: zodNamed, zodName: name}
	case module.role == sdkV2Module && name == "fromJsonSchema":
		field := module.importMember(name)
		field.role = fromJsonSchemaFn
		return field
	case module.role == zodToJsonSchemaModule && name == "zodToJsonSchema":
		return binding{role: zodToJsonSchemaFn}
	default:
		field := module.importMember(name)
		switch {
		case field.ref.file != "" && field.ref.name != "" && field.ref.name != "*":
			field.origin = serverOrigin{kind: originImport, ref: field.ref}
		case module.origin.kind != originNone:
			switch module.origin.kind {
			case originParam:
				field.origin = serverOrigin{kind: originParamProp, fnID: module.origin.fnID, paramIdx: module.origin.paramIdx, prop: name}
			default:
				if name == "server" && !module.origin.unwrapLow {
					field.origin = module.origin
					field.origin.unwrapLow = true
				}
			}
		case module.objOriginProps != nil:
			if propOrigin, ok := module.objOriginProps[name]; ok {
				field.origin = propOrigin
			}
		}
		if module.origin.kind == originFactoryCall && field.origin.kind == originNone {
			field.tableOrigin = module.origin
			field.tableProp = name
		}
		if module.graphOwner != 0 && module.graphSlot.Field == "" {
			field.graphOwner, field.graphSlot = module.graphOwner, module.graphSlot
			field.graphSlot.Field = name
		}
		if !module.mutable && module.manifest != nil && name == "tools" {
			field.manifest = module.manifest
			field.manifestDeclID = module.manifestDeclID
		}
		if !module.mutable && name != "" && name != "*" {
			switch {
			case module.origin.kind == originFactoryCall && (module.origin.localFnID != 0 || module.origin.ref.file != ""):
				field.handlerObj = &handlerObjRef{
					kind:      handlerObjFactory,
					ref:       module.origin.ref,
					localFnID: module.origin.localFnID,
					prop:      name,
					initID:    module.initID,
				}
			case module.ref.file != "" && module.ref.name != "" && module.ref.name != "*":
				field.handlerObj = &handlerObjRef{
					kind:   handlerObjConst,
					ref:    module.ref,
					prop:   name,
					initID: module.initID,
				}
			}
		}
		return field
	}
}

func requestParamsOwner(b binding) uintptr {
	if b.reqParamsOwner != 0 {
		return b.reqParamsOwner
	}
	if b.paramOwner != 0 && b.public == "params" {
		return b.paramOwner
	}
	return 0
}

func memberTypeRole(modRole role, name string) role {
	if modRole == sdkV2Module {
		return member(binding{role: sdkV2Module}, name).typeRole
	}
	switch {
	case modRole == sdkModule && name == "McpServer":
		return constructor
	case modRole == lowModule && name == "Server":
		return lowConstructor
	case modRole == fastModule && (name == "FastMCP" || name == "MCPRouter"):
		return fastConstructor
	default:
		return unknown
	}
}

func serverRoleBinding(ctor role, id serverInstanceKey) binding {
	var r role
	switch ctor {
	case constructor:
		r = server
	case lowConstructor:
		r = lowServer
	case fastConstructor:
		r = fastServer
	default:
		return binding{}
	}
	return binding{
		role:     r,
		instance: id,
		origin:   serverOrigin{kind: originConcrete, role: r, instance: id},
	}
}

func isServerCtorRole(r role) bool {
	return r == constructor || r == lowConstructor || r == fastConstructor
}

func isServerInstanceRole(r role) bool {
	return r == server || r == lowServer || r == fastServer
}

func (f *sourceFile) typeAnnotationRole(typeNode *sitter.Node, env *scope) role {
	return f.resolveTypeAnnotation(typeNode, env).ctor
}

func (f *sourceFile) resolveTypeAnnotation(typeNode *sitter.Node, env *scope) typeExport {
	return f.resolveTypeNode(typeNode, env, 0, 0, nil)
}

func (f *sourceFile) resolveTypeAliasDecl(decl *sitter.Node, env *scope) typeExport {
	if kind(decl) != "type_alias_declaration" || decl.ChildByFieldName("type_parameters") != nil {
		return typeExport{}
	}
	return f.resolveTypeNode(decl.ChildByFieldName("value"), env, 0, 0, []uintptr{decl.Id()})
}

func (f *sourceFile) isTypeNameShadowed(name string, env *scope) bool {
	for s := env; s != nil; s = s.parent {
		if s.shadowedTypeParams[name] {
			return true
		}
		if _, ok := s.typeAliases[name]; ok {
			return true
		}
		if _, ok := s.typeImports[name]; ok {
			return true
		}
	}
	return false
}

func (f *sourceFile) resolveTypeName(name string, env *scope, depth, aliasHops int, visited []uintptr) typeExport {
	if name == "" || f.remaining < 0 {
		return typeExport{}
	}
	for s := env; s != nil; s = s.parent {
		if s.shadowedTypeParams[name] {
			return typeExport{}
		}
		if decl, ok := s.typeAliases[name]; ok {
			if decl == nil || aliasHops >= maxPropDepth || slices.Contains(visited, decl.Id()) {
				return typeExport{}
			}
			return f.resolveTypeNode(decl.ChildByFieldName("value"), s, depth+1, aliasHops+1, append(visited, decl.Id()))
		}
		if tb, ok := s.typeImports[name]; ok {
			if isServerCtorRole(tb.ctor) {
				return typeExport{ctor: tb.ctor}
			}
			if tb.ref.file != "" && tb.ref.name != "*" {
				return typeExport{imported: tb.ref}
			}
			return typeExport{}
		}
		if b, ok := s.names[name]; ok && isServerCtorRole(b.typeRole) {
			return typeExport{ctor: b.typeRole}
		}
	}
	return typeExport{}
}

func (f *sourceFile) resolveTypeNode(typeNode *sitter.Node, env *scope, depth, aliasHops int, visited []uintptr) typeExport {
	if typeNode == nil || depth > 16 || aliasHops > maxPropDepth || typeNode.EndByte()-typeNode.StartByte() > 4096 || f.remaining < 0 {
		return typeExport{}
	}
	f.remaining--
	t := typeNode
	if kind(t) == "type_annotation" {
		t = first(t)
	}
	t = unwrapTSType(t)
	switch kind(t) {
	case "type_identifier":
		return f.resolveTypeName(f.text(t), env, depth, aliasHops, visited)
	case "nested_type_identifier":
		mod := t.ChildByFieldName("module")
		name := t.ChildByFieldName("name")
		if kind(mod) == "identifier" && name != nil {
			modName := f.text(mod)
			memberName := f.text(name)
			for s := env; s != nil; s = s.parent {
				if tb, ok := s.typeImports[modName]; ok {
					if tr := memberTypeRole(tb.modRole, memberName); tr != unknown {
						return typeExport{ctor: tr}
					}
					if tb.ref.file != "" && (tb.ref.name == "" || tb.ref.name == "*") {
						return typeExport{imported: importRef{file: tb.ref.file, name: memberName}}
					}
					return typeExport{}
				}
				if b, ok := s.names[modName]; ok && b.typeRole != unknown {
					if tr := memberTypeRole(b.typeRole, memberName); tr != unknown {
						return typeExport{ctor: tr}
					}
				}
			}
		}
	case "generic_type":
		nameNode := t.ChildByFieldName("name")
		typeArgs := t.ChildByFieldName("type_arguments")
		if kind(nameNode) == "type_identifier" && kind(typeArgs) == "type_arguments" {
			utilName := f.text(nameNode)
			wantArgs := 0
			switch utilName {
			case "Pick", "Omit":
				wantArgs = 2
			case "Readonly":
				wantArgs = 1
			}
			if wantArgs > 0 && childCount(typeArgs) == wantArgs && !f.isTypeNameShadowed(utilName, env) {
				return f.resolveTypeNode(first(typeArgs), env, depth+1, aliasHops, visited)
			}
		}
		if kind(nameNode) == "type_identifier" {
			if res := f.resolveTypeName(f.text(nameNode), env, depth+1, aliasHops, visited); res.ctor != unknown || res.imported.file != "" {
				return res
			}
		}
	}
	return typeExport{}
}

func isMcpAgentBinding(b binding) bool {
	return b.role == sdkModule && strings.HasSuffix(b.qualified, ".McpAgent")
}

func (f *sourceFile) classExtendsMcpAgent(classNode *sitter.Node, env *scope) bool {
	if classNode == nil {
		return false
	}
	var extends *sitter.Node
	var find func(*sitter.Node, int)
	find = func(cur *sitter.Node, depth int) {
		if cur == nil || extends != nil || depth > 8 {
			return
		}
		if cur.Kind() == "extends_clause" {
			extends = cur
			return
		}
		if cur.Kind() == "class_body" {
			return
		}
		for child := range children(cur) {
			find(child, depth+1)
			if extends != nil {
				return
			}
		}
	}
	find(classNode, 0)
	if extends == nil {
		return false
	}
	for child := range children(extends) {
		if kind(child) == "type_arguments" {
			continue
		}
		if isMcpAgentBinding(f.reference(child, env)) {
			return true
		}
	}
	return false
}

func (f *sourceFile) recordVendoredSDKClass(n *sitter.Node) {
	if n == nil || n.Kind() != "class_declaration" {
		return
	}
	nameNode := n.ChildByFieldName("name")
	if nameNode == nil {
		return
	}
	name := f.text(nameNode)
	if name != "McpServer" && name != "Server" {
		return
	}
	body := n.ChildByFieldName("body")
	if kind(body) != "class_body" {
		return
	}
	methods := make(map[string]bool)
	for m := range children(body) {
		var methodName *sitter.Node
		switch m.Kind() {
		case "method_definition":
			methodName = m.ChildByFieldName("name")
		case "public_field_definition", "field_definition":
			methodName = m.ChildByFieldName("name")
			if methodName == nil {
				methodName = m.ChildByFieldName("property")
			}
			if !isFunction(unwrapExpr(m.ChildByFieldName("value"))) {
				continue
			}
		default:
			continue
		}
		if methodName == nil {
			continue
		}
		if kind(methodName) != "property_identifier" && kind(methodName) != "private_property_identifier" {
			continue
		}
		methods[f.text(methodName)] = true
	}
	var classRole role
	switch name {
	case "McpServer":
		if (methods["tool"] || methods["registerTool"]) &&
			(methods["_createRegisteredTool"] || methods["setRequestHandler"] || methods["connect"]) {
			classRole = sdkModule
		}
	case "Server":
		if methods["setRequestHandler"] && methods["connect"] {
			classRole = lowModule
		}
	}
	if classRole == unknown {
		return
	}
	if f.vendoredSDKClasses == nil {
		f.vendoredSDKClasses = make(map[string]role)
	}
	if prev, ok := f.vendoredSDKClasses[name]; ok && prev != classRole {
		f.vendoredSDKClasses[name] = unknown
		return
	}
	f.vendoredSDKClasses[name] = classRole
}

func (f *sourceFile) finalizeVendoredSDKClasses() {
	if f.listLine == 0 || f.callLine == 0 || len(f.vendoredSDKClasses) == 0 {
		f.vendoredSDKClasses = nil
		return
	}
	for _, name := range slices.Sorted(maps.Keys(f.vendoredSDKClasses)) {
		if f.vendoredSDKClasses[name] == unknown {
			delete(f.vendoredSDKClasses, name)
		}
	}
	if len(f.vendoredSDKClasses) == 0 {
		f.vendoredSDKClasses = nil
		return
	}
	f.isVendoredSDKFile = true
}

func (f *sourceFile) classTiedToMCP(classNode *sitter.Node, env *scope) bool {
	if classNode == nil || env == nil {
		return false
	}
	tied := false
	var visit func(n *sitter.Node, depth int)
	visit = func(n *sitter.Node, depth int) {
		if n == nil || tied || depth > 64 {
			return
		}
		switch n.Kind() {
		case "extends_clause":
			for child := range children(n) {
				if kind(child) == "type_arguments" {
					continue
				}
				ref := f.reference(child, env)
				if isServerCtorRole(ref.role) || isMcpAgentBinding(ref) {
					tied = true
					return
				}
			}
		case "new_expression":
			if isServerCtorRole(f.reference(n.ChildByFieldName("constructor"), env).role) {
				tied = true
				return
			}
		case "type_annotation":
			if isServerCtorRole(f.resolveTypeAnnotation(n, env).ctor) {
				tied = true
				return
			}
		}
		for child := range children(n) {
			visit(child, depth+1)
		}
	}
	visit(classNode, 0)
	return tied
}

func (f *sourceFile) getClassSummary(n *sitter.Node, env *scope) *classSummary {
	if n == nil {
		return nil
	}
	if cls := f.classes[n.Id()]; cls != nil {
		return cls
	}
	var name string
	if nameNode := n.ChildByFieldName("name"); nameNode != nil {
		name = f.text(nameNode)
	}
	cls := &classSummary{
		name:          name,
		methods:       make(map[string]*handlerBody),
		staticMethods: make(map[string]*handlerBody),
		mcpTied:       f.classTiedToMCP(n, env),
	}
	f.classes[n.Id()] = cls
	f.remaining -= 64 + len(name)
	if body := n.ChildByFieldName("body"); kind(body) == "class_body" {
		for m := range children(body) {
			if m.Kind() != "method_definition" || hasToken(m, "get") || hasToken(m, "set") {
				continue
			}
			mNameNode := m.ChildByFieldName("name")
			if kind(mNameNode) != "property_identifier" && kind(mNameNode) != "private_property_identifier" {
				continue
			}
			mName := f.text(mNameNode)
			isStatic := hasToken(m, "static")
			if mName == "constructor" && !isStatic {
				continue
			}
			mb := f.body(m)
			mb.graph.Class = cls.name
			if isStatic {
				cls.staticMethods[mName] = mb
			} else {
				cls.methods[mName] = mb
			}
		}
	}
	return cls
}

func (f *sourceFile) collectMutatedThisFields(n *sitter.Node, out map[string]bool, depth int) {
	if n == nil || depth > maxDepth || f.remaining < 0 {
		return
	}
	f.remaining--
	switch n.Kind() {
	case "class_declaration", "class":
		return
	case "assignment_expression", "augmented_assignment_expression":
		left := unwrapExpr(n.ChildByFieldName("left"))
		if kind(left) == "member_expression" && kind(unwrapExpr(left.ChildByFieldName("object"))) == "this" {
			out[f.text(left.ChildByFieldName("property"))] = true
		}
	case "update_expression":
		arg := unwrapExpr(n.ChildByFieldName("argument"))
		if kind(arg) == "member_expression" && kind(unwrapExpr(arg.ChildByFieldName("object"))) == "this" {
			out[f.text(arg.ChildByFieldName("property"))] = true
		}
	case "unary_expression":
		if kind(n.ChildByFieldName("operator")) == "delete" {
			arg := unwrapExpr(n.ChildByFieldName("argument"))
			if kind(arg) == "member_expression" && kind(unwrapExpr(arg.ChildByFieldName("object"))) == "this" {
				out[f.text(arg.ChildByFieldName("property"))] = true
			}
		}
	}
	for child := range children(n) {
		f.collectMutatedThisFields(child, out, depth+1)
	}
}

func (f *sourceFile) typeAnnotationClass(typeNode *sitter.Node, env *scope, depth int) classRef {
	if typeNode == nil || depth > maxDepth || typeNode.EndByte()-typeNode.StartByte() > 4096 || f.remaining < 0 {
		return classRef{}
	}
	f.remaining--
	t := typeNode
	if kind(t) == "type_annotation" {
		t = first(t)
	}
	t = unwrapTSType(t)
	if kind(t) == "union_type" {
		var found classRef
		for child := range children(t) {
			cur := unwrapTSType(child)
			if kind(cur) == "predefined_type" || kind(cur) == "literal_type" {
				txt := f.text(cur)
				if txt == "null" || txt == "undefined" {
					continue
				}
			}
			c := f.typeAnnotationClass(cur, env, depth+1)
			if (c.local == nil && c.imported.file == "") || (found.local != nil || found.imported.file != "") {
				return classRef{}
			}
			found = c
		}
		return found
	}
	switch kind(t) {
	case "type_identifier":
		name := f.text(t)
		for s := env; s != nil; s = s.parent {
			if s.shadowedTypeParams[name] {
				return classRef{}
			}
			if _, ok := s.names[name]; ok {
				break
			}
		}
		b, _ := env.lookup(name)
		if b.mutable {
			return classRef{}
		}
		if b.classSummary != nil {
			return classRef{local: b.classSummary}
		}
		if b.typeClass.local != nil || b.typeClass.imported.file != "" {
			return b.typeClass
		}
		if b.ref.file != "" && b.ref.name != "*" {
			return classRef{imported: b.ref}
		}
	case "nested_type_identifier":
		mod := t.ChildByFieldName("module")
		name := t.ChildByFieldName("name")
		if kind(mod) == "identifier" && name != nil {
			b, _ := env.lookup(f.text(mod))
			if !b.mutable && b.ref.file != "" && (b.ref.name == "" || b.ref.name == "*") {
				return classRef{imported: importRef{file: b.ref.file, name: f.text(name)}}
			}
		}
	}
	return classRef{}
}

func (f *sourceFile) parameterTypeBinding(param *sitter.Node, env *scope) (binding, importRef) {
	if kind(param) != "required_parameter" && kind(param) != "optional_parameter" {
		return binding{}, importRef{}
	}
	if kind(param.ChildByFieldName("pattern")) != "identifier" {
		return binding{}, importRef{}
	}
	typeNode := param.ChildByFieldName("type")
	typeRes := f.resolveTypeAnnotation(typeNode, env)
	b := serverRoleBinding(typeRes.ctor, f.instanceKey(param.Id()))
	if inst := f.typeAnnotationClass(typeNode, env, 0); inst.local != nil || inst.imported.file != "" {
		b.instanceClass = inst
	}
	return b, typeRes.imported
}

func (f *sourceFile) scanClassFields(classNode, body *sitter.Node, env *scope) {
	if kind(body) != "class_body" {
		return
	}
	clsID := f.classID(classNode)
	cls := f.getClassSummary(classNode, env)
	cvi := f.classValues[clsID]
	if cvi == nil {
		cvi = newClassValueInfo()
		f.classValues[clsID] = cvi
	}
	mutatedFields := make(map[string]bool)
	mutatedStaticFields := make(map[string]bool)
	var constructor *sitter.Node
	for m := range children(body) {
		if m.Kind() != "method_definition" {
			continue
		}
		receiver := env
		if hasToken(m, "static") {
			receiver = env.staticReceiver
		}
		name := m.ChildByFieldName("name")
		f.methodClass[m.Id()] = clsID
		if f.text(name) == "constructor" && receiver == env {
			constructor = m
		} else if (kind(name) == "property_identifier" || kind(name) == "private_property_identifier") && !hasToken(m, "get") && !hasToken(m, "set") {
			mName := f.text(name)
			receiver.setField(mName, binding{handler: m})
			mb := f.body(m)
			mb.graph.Class = cls.name
			if receiver == env {
				cls.methods[mName] = mb
				f.collectMutatedThisFields(m.ChildByFieldName("body"), mutatedFields, 0)
			} else {
				cls.staticMethods[mName] = mb
				f.collectMutatedThisFields(m.ChildByFieldName("body"), mutatedStaticFields, 0)
			}
		}
	}
	// Pre-scan arrow/function class fields and non-straight-line constructor
	// statements for `this.<prop>` mutations before resolving immutable fields.
	for m := range children(body) {
		if m.Kind() == "public_field_definition" || m.Kind() == "field_definition" {
			if init := unwrapExpr(m.ChildByFieldName("value")); isFunction(init) {
				if hasToken(m, "static") {
					f.collectMutatedThisFields(init.ChildByFieldName("body"), mutatedStaticFields, 0)
				} else {
					f.collectMutatedThisFields(init.ChildByFieldName("body"), mutatedFields, 0)
				}
			}
		}
	}
	if constructor != nil {
		for stmt := range children(constructor.ChildByFieldName("body")) {
			if stmt.Kind() == "expression_statement" {
				assign := first(stmt)
				if kind(assign) == "assignment_expression" {
					left := unwrapExpr(assign.ChildByFieldName("left"))
					if kind(left) == "member_expression" && kind(unwrapExpr(left.ChildByFieldName("object"))) == "this" {
						// Straight-line `this.<prop> = ...` is handled below with seenCtorFields;
						// still scan its RHS for nested mutations.
						f.collectMutatedThisFields(assign.ChildByFieldName("right"), mutatedFields, 0)
						continue
					}
				}
			}
			f.collectMutatedThisFields(stmt, mutatedFields, 0)
		}
	}
	cvi.mutatedFields = maps.Clone(mutatedFields)
	typedFields := make(map[string]bool)
	for m := range children(body) {
		if m.Kind() != "public_field_definition" && m.Kind() != "field_definition" {
			continue
		}
		name := m.ChildByFieldName("name")
		if name == nil { // JavaScript grammar
			name = m.ChildByFieldName("property")
		}
		if name == nil {
			continue
		}
		receiver := env
		if hasToken(m, "static") {
			receiver = env.staticReceiver
		}
		propName := f.text(name)
		initializer := m.ChildByFieldName("value")
		if receiver == env && initializer != nil {
			cvi.fieldInits[propName] = initializer
		}
		b := f.value(initializer, receiver)
		switch {
		case initializer == nil:
			typeRes := f.resolveTypeAnnotation(m.ChildByFieldName("type"), env)
			b = serverRoleBinding(typeRes.ctor, f.instanceKey(m.Id()))
			if receiver == env {
				if b.role != unknown {
					typedFields[propName] = true
				} else if typeRes.imported.file != "" {
					typedFields[propName] = true
					b.origin = serverOrigin{kind: originClassField, classID: clsID, field: propName}
					f.remaining -= 48 + len(propName)
					f.typedFieldTypeRefs = append(f.typedFieldTypeRefs, typedFieldTypeRef{
						slot:     propFieldSlot{file: f.path, classID: clsID, field: propName},
						instance: f.instanceKey(m.Id()),
						ref:      typeRes.imported,
					})
				}
				if !mutatedFields[propName] {
					b.instanceClass = f.typeAnnotationClass(m.ChildByFieldName("type"), env, 0)
				}
			}
		case receiver == env:
			if b.handler != nil && !mutatedFields[propName] {
				mb := f.body(b.handler)
				mb.graph.Class = cls.name
				cls.methods[propName] = mb
			}
			if mutatedFields[propName] {
				b.instanceClass = classRef{}
			} else if initCall := f.httpFactoryCall(initializer, receiver); initCall != nil {
				b.httpFactory = initCall
			}
			if b.role == unknown && b.origin.kind != originNone {
				f.fieldAssignEdges = append(f.fieldAssignEdges, fieldAssignEdge{classID: clsID, field: propName, origin: b.origin})
				b.origin = serverOrigin{kind: originClassField, classID: clsID, field: propName}
			}
		case receiver == env.staticReceiver:
			if b.handler != nil && !mutatedStaticFields[propName] {
				mb := f.body(b.handler)
				mb.graph.Class = cls.name
				cls.staticMethods[propName] = mb
			}
			if !mutatedStaticFields[propName] {
				if initCall := f.httpFactoryCall(initializer, receiver); initCall != nil {
					b.httpFactory = initCall
				}
			}
		}
		receiver.setField(propName, b)
	}
	if constructor == nil {
		return
	}
	ctorFnID := f.fnID(constructor)
	f.classCtors[clsID] = ctorFnID
	// Initializers run before the constructor body regardless of source order.
	params := &scope{parent: env, names: make(map[string]binding)}
	ctorParamNames := make(map[string]int)
	pos := 0
	for param := range children(constructor.ChildByFieldName("parameters")) {
		b, _ := f.parameterTypeBinding(param, env)
		if b.role == unknown {
			b.origin = serverOrigin{kind: originParam, fnID: ctorFnID, paramIdx: pos}
		}
		f.bindPattern(params, param, b, 0)
		pattern := param.ChildByFieldName("pattern")
		if kind(pattern) == "identifier" {
			ctorParamNames[f.text(pattern)] = pos
		}
		if hasToken(param, "accessibility_modifier") || hasToken(param, "readonly") {
			propName := f.text(pattern)
			if propName != "" {
				cvi.ctorParamFields[propName] = pos
			}
			if mutatedFields[propName] {
				b.instanceClass = classRef{}
			}
			if b.role == unknown && b.origin.kind != originNone {
				f.fieldAssignEdges = append(f.fieldAssignEdges, fieldAssignEdge{classID: clsID, field: propName, origin: b.origin})
				b.origin = serverOrigin{kind: originClassField, classID: clsID, field: propName}
			}
			env.setField(propName, b)
		}
		pos++
	}
	seenCtorFields := make(map[string]bool)
	for stmt := range children(constructor.ChildByFieldName("body")) {
		if stmt.Kind() == "lexical_declaration" || stmt.Kind() == "variable_declaration" {
			for decl := range children(stmt) {
				value, name := decl.ChildByFieldName("value"), decl.ChildByFieldName("name")
				f.bindPattern(params, name, f.value(value, params), 0)
			}
			continue
		}
		if stmt.Kind() != "expression_statement" {
			continue
		}
		assign := first(stmt)
		if kind(assign) != "assignment_expression" && kind(assign) != "augmented_assignment_expression" {
			continue
		}
		left := unwrapExpr(assign.ChildByFieldName("left"))
		if kind(left) == "member_expression" && kind(unwrapExpr(left.ChildByFieldName("object"))) == "this" {
			prop := f.text(left.ChildByFieldName("property"))
			right := assign.ChildByFieldName("right")
			if assign.Kind() == "assignment_expression" {
				cvi.ctorAssigned[prop]++
				if kind(unwrapExpr(right)) == "identifier" {
					if idx, ok := ctorParamNames[f.text(unwrapExpr(right))]; ok {
						cvi.ctorFieldParams[prop] = idx
						delete(cvi.ctorFieldExprs, prop)
					} else {
						cvi.ctorFieldExprs[prop] = right
						delete(cvi.ctorFieldParams, prop)
					}
				} else {
					cvi.ctorFieldExprs[prop] = right
					delete(cvi.ctorFieldParams, prop)
				}
			}
			var b binding
			if assign.Kind() == "assignment_expression" {
				b = f.value(right, params)
			}
			if mutatedFields[prop] || seenCtorFields[prop] {
				b.instanceClass = classRef{}
			} else if assign.Kind() == "assignment_expression" {
				if initCall := f.httpFactoryCall(assign.ChildByFieldName("right"), params); initCall != nil {
					b.httpFactory = initCall
				}
			}
			seenCtorFields[prop] = true
			if b.role == unknown && b.origin.kind == originNone && b.handler == nil && b.instanceClass.local == nil && b.instanceClass.imported.file == "" && b.httpFactory == nil && typedFields[prop] {
				if prev, ok := env.classFields[prop]; ok && prev.httpFactory != nil {
					prev.httpFactory = nil
					env.setField(prop, prev)
				}
				continue
			}
			if b.role == unknown && b.origin.kind != originNone {
				f.fieldAssignEdges = append(f.fieldAssignEdges, fieldAssignEdge{classID: clsID, field: prop, origin: b.origin})
				b.origin = serverOrigin{kind: originClassField, classID: clsID, field: prop}
			}
			env.setField(prop, b)
		}
	}
}

func hasTypeModifier(n *sitter.Node) bool {
	cursor := n.Walk()
	defer cursor.Close()
	for ok := cursor.GotoFirstChild(); ok; ok = cursor.GotoNextSibling() {
		child := cursor.Node()
		if child.Kind() == "type" && !child.IsNamed() {
			return true
		}
	}
	return false
}

func (f *sourceFile) bindImport(n *sitter.Node, env *scope) {
	typeOnly := hasTypeModifier(n)
	clause := first(n)
	record := !typeOnly && !allTypeSpecifiers(clause)
	if !typeOnly && len(f.manifests) > 0 {
		if source := n.ChildByFieldName("source"); source != nil {
			if lit := f.literal(source); lit != nil && strings.HasSuffix(strings.ToLower(*lit), ".json") {
				includeRoot := !strings.HasPrefix(*lit, "./") && !strings.HasPrefix(*lit, "../")
				if data, ok := lookupManifest(f.manifests, f.path, *lit, includeRoot); ok && kind(clause) == "import_clause" {
					bound := false
					for item := range children(clause) {
						if item.Kind() == "identifier" {
							env.names[f.text(item)] = binding{manifest: data, manifestDeclID: item.Id()}
							bound = true
						}
					}
					if bound {
						return
					}
				}
			}
		}
	}
	module := f.moduleBindingWithIndicator(n.ChildByFieldName("source"), record)
	if record {
		if spec := f.literal(n.ChildByFieldName("source")); spec != nil {
			f.recordNestJSImport(*spec, clause)
		}
	}
	if kind(clause) != "import_clause" {
		return
	}
	for item := range children(clause) {
		switch item.Kind() {
		case "identifier":
			local := f.text(item)
			var ti typeBinding
			if module.ref.file != "" {
				ti.ref = importRef{file: module.ref.file, name: "default"}
			}
			env.setTypeImport(local, ti)
			if typeOnly {
				if module.ref.file != "" {
					env.names[local] = binding{typeClass: classRef{imported: importRef{file: module.ref.file, name: "default"}}}
				}
				continue
			}
			b := module
			b.ref.name = "default"
			switch b.role {
			case zod:
			case zodToJsonSchemaModule:
				b.role = zodToJsonSchemaFn
			default:
				b.role = unknown
				if b.ref.file != "" {
					b.origin = serverOrigin{kind: originImport, ref: b.ref}
					proxyID := f.proxyForImport(b.ref, item.Id())
					b.transportNode = proxyID
					b.transportImport = facts.TransportSymbol{File: b.ref.file, Name: b.ref.name}
					f.transports.InheritImport(proxyID, b.transportImport)
				}
			}
			env.names[local] = b
		case "namespace_import":
			local := f.text(first(item))
			ti := typeBinding{modRole: module.role}
			if module.ref.file != "" {
				ti.ref = importRef{file: module.ref.file, name: "*"}
			}
			env.setTypeImport(local, ti)
			if typeOnly {
				if module.role != unknown {
					env.names[local] = binding{typeRole: module.role}
				}
				continue
			}
			b := module
			b.typeRole = module.role
			b.ref.name = "*"
			env.names[local] = b
		case "named_imports":
			for spec := range children(item) {
				name := spec.ChildByFieldName("name")
				local := spec.ChildByFieldName("alias")
				if local == nil {
					local = name
				}
				origName := f.text(name)
				localName := f.text(local)
				var ti typeBinding
				if tr := memberTypeRole(module.role, origName); tr != unknown {
					ti.ctor = tr
				} else if module.ref.file != "" {
					ti.ref = importRef{file: module.ref.file, name: origName}
				}
				env.setTypeImport(localName, ti)
				if typeOnly || hasTypeModifier(spec) {
					var tb binding
					if tr := memberTypeRole(module.role, origName); tr != unknown {
						tb.typeRole = tr
					}
					if module.ref.file != "" {
						tb.typeClass = classRef{imported: importRef{file: module.ref.file, name: origName}}
					}
					if tb.typeRole != unknown || tb.typeClass.imported.file != "" {
						env.names[localName] = tb
					}
					continue
				}
				mb := member(module, origName)
				mb.importedName = origName
				if mb.ref.file != "" && mb.ref.name != "" {
					proxyID := f.proxyForImport(mb.ref, spec.Id())
					mb.transportNode = proxyID
					mb.transportImport = facts.TransportSymbol{File: mb.ref.file, Name: mb.ref.name}
					f.transports.InheritImport(proxyID, mb.transportImport)
				}
				env.names[localName] = mb
			}
		}
	}
}

func allTypeSpecifiers(clause *sitter.Node) bool {
	if kind(clause) != "import_clause" || childCount(clause) != 1 {
		return false
	}
	named := first(clause)
	if kind(named) != "named_imports" || childCount(named) == 0 {
		return false
	}
	for spec := range children(named) {
		if !hasTypeModifier(spec) {
			return false
		}
	}
	return true
}

// Bind only actual names, never identifiers used in defaults or type annotations.
func (f *sourceFile) bindPattern(env *scope, n *sitter.Node, b binding, depth int) {
	if n == nil || depth > maxDepth {
		return
	}
	switch n.Kind() {
	case "identifier", "shorthand_property_identifier_pattern":
		env.names[f.text(n)] = b
	case "required_parameter", "optional_parameter":
		f.bindPattern(env, n.ChildByFieldName("pattern"), b, depth+1)
	case "assignment_pattern", "object_assignment_pattern":
		// Preserve request destructuring defaults like `arguments: args = {}`.
		var defaultBinding binding
		if b.reqParamsOwner != 0 || b.reqNameOwner != 0 || b.reqURIOwner != 0 || b.reqArgsOwner != 0 {
			defaultBinding = b
		}
		if b.origin.kind != originNone {
			defaultBinding.origin = b.origin
		}
		if b.tableOrigin.kind != originNone {
			defaultBinding.tableOrigin = b.tableOrigin
			defaultBinding.tableProp = b.tableProp
		}
		defaultBinding.handlerObj = b.handlerObj
		defaultBinding.initID = b.initID
		f.bindPattern(env, n.ChildByFieldName("left"), defaultBinding, depth+1)
	case "rest_pattern":
		f.bindPattern(env, first(n), binding{}, depth+1)
	case "array_pattern", "object_pattern":
		for field := range children(n) {
			if n.Kind() == "object_pattern" && field.Kind() == "rest_pattern" {
				var restBinding binding
				switch b.origin.kind {
				case originParam:
					restBinding.origin = serverOrigin{kind: originParamProp, fnID: b.origin.fnID, paramIdx: b.origin.paramIdx, prop: "*"}
				case originParamProp:
					restBinding.origin = b.origin
				}
				restBinding.tableOrigin = b.tableOrigin
				restBinding.tableProp = b.tableProp
				f.bindPattern(env, first(field), restBinding, depth+1)
				continue
			}
			target, key := field, field
			if field.Kind() == "pair_pattern" {
				target, key = field.ChildByFieldName("value"), field.ChildByFieldName("key")
			}
			var fieldBinding binding
			if kind(key) == "property_identifier" || kind(key) == "shorthand_property_identifier_pattern" {
				fieldBinding = member(b, f.text(key))
			}
			f.bindPattern(env, target, fieldBinding, depth+1)
		}
	}
}

// A bounded expression lookup recognizes SDK/Zod imports, constructors and
// local function values without evaluating arbitrary calls or member chains.
func (f *sourceFile) value(n *sitter.Node, env *scope) binding {
	return f.valueDepth(n, env, 0)
}

func (f *sourceFile) valueDepth(n *sitter.Node, env *scope, depth int) binding {
	if depth > maxDepth {
		return binding{}
	}
	n = unwrapExpr(n)
	switch kind(n) {
	case "new_expression":
		ctor := f.referenceDepth(n.ChildByFieldName("constructor"), env, depth+1)
		if b := serverRoleBinding(ctor.role, f.instanceKey(n.Id())); b.role != unknown {
			return b
		}
		if !ctor.mutable {
			if ctor.classSummary != nil {
				return binding{instanceClass: classRef{local: ctor.classSummary}}
			}
			if ctor.ref.file != "" && ctor.ref.name != "*" {
				inst := f.instanceKey(n.Id())
				f.noteVendoredClassUse(ctor.ref)
				return binding{
					instanceClass: classRef{imported: ctor.ref},
					origin:        serverOrigin{kind: originImport, ref: ctor.ref, instance: inst},
					instance:      inst,
				}
			}
		}
		return binding{}
	case "class":
		return binding{classID: f.classID(n), classSummary: f.getClassSummary(n, env)}
	case "object":
		obj := f.object(n)
		var props map[string]serverOrigin
		for _, k := range slices.Sorted(maps.Keys(obj.values)) {
			vb := f.valueDepth(obj.values[k], env, depth+1)
			if vb.origin.kind != originNone {
				if props == nil {
					props = make(map[string]serverOrigin)
				}
				props[k] = vb.origin
			}
		}
		if len(props) > 0 {
			return binding{objOriginProps: props}
		}
	case "function_expression", "arrow_function", "method_definition", "function_declaration":
		return binding{handler: n}
	case "binary_expression":
		if op := f.text(n.ChildByFieldName("operator")); op == "??" || op == "||" {
			if left := f.valueDepth(n.ChildByFieldName("left"), env, depth+1); left.reqArgsOwner != 0 || left.reqParamsOwner != 0 || (left.paramOwner != 0 && left.public == "") {
				return left
			}
		}
	default:
		return f.referenceDepth(n, env, depth)
	}
	return binding{}
}

func (f *sourceFile) reference(n *sitter.Node, env *scope) binding {
	return f.referenceDepth(n, env, 0)
}

func (f *sourceFile) referenceDepth(n *sitter.Node, env *scope, depth int) binding {
	if depth > maxDepth {
		return binding{}
	}
	n = unwrapExpr(n)
	if kind(n) == "member_expression" {
		objNode := unwrapExpr(n.ChildByFieldName("object"))
		prop := f.text(n.ChildByFieldName("property"))
		if kind(objNode) == "this" {
			return env.lookupField(prop)
		}
		obj := f.valueDepth(objNode, env, depth+1)
		return member(obj, prop)
	}
	return f.baseDepth(n, env, depth)
}

func (f *sourceFile) base(n *sitter.Node, env *scope) binding {
	return f.baseDepth(n, env, 0)
}

func (f *sourceFile) baseDepth(n *sitter.Node, env *scope, depth int) binding {
	n = unwrapExpr(n)
	switch kind(n) {
	case "identifier", "shorthand_property_identifier":
		b, _ := env.lookup(f.text(n))
		return b
	case "call_expression":
		fn := unwrapExpr(n.ChildByFieldName("function"))
		if kind(fn) == "member_expression" && f.text(fn.ChildByFieldName("property")) == "bind" {
			return f.boundRegistration(fn, onlyArgument(n.ChildByFieldName("arguments")), env, depth)
		}
		if kind(fn) == "identifier" && f.text(fn) == "require" {
			if _, shadowed := env.lookup("require"); !shadowed {
				return f.moduleBinding(onlyArgument(n.ChildByFieldName("arguments")))
			}
		}
		if kind(fn) == "identifier" {
			b, _ := env.lookup(f.text(fn))
			if ctor := f.factoryRole(b.handler); ctor != unknown {
				return serverRoleBinding(ctor, f.instanceKey(n.Id()))
			}
			if b.handler != nil {
				return binding{origin: serverOrigin{kind: originFactoryCall, localFnID: f.recordHandlerFactoryCandidate(b.handler), instance: f.instanceKey(n.Id())}}
			}
			if b.ref.file != "" && b.ref.name != "*" {
				return binding{origin: serverOrigin{kind: originFactoryCall, ref: b.ref, instance: f.instanceKey(n.Id())}}
			}
		} else if kind(fn) == "member_expression" {
			b := f.referenceDepth(fn, env, depth+1)
			if b.ref.file != "" && b.ref.name != "" && b.ref.name != "*" {
				return binding{origin: serverOrigin{kind: originFactoryCall, ref: b.ref, instance: f.instanceKey(n.Id())}}
			}
		}
	}
	return binding{}
}

// Each branch has its own fixed-size lookup trail, including when traversing
// a spread or schema composition. Node IDs distinguish shadowed declarations.
type constTrail struct {
	ids   [maxConstDepth]uintptr
	count int
}

func (f *sourceFile) resolveConst(n *sitter.Node, t constTrail) (*sitter.Node, constTrail) {
	for {
		n = unwrapExpr(n)
		if kind(n) != "identifier" && kind(n) != "shorthand_property_identifier" {
			return n, t
		}
		value := f.constRefs[n.Id()]
		if value == nil || t.count == len(t.ids) || f.mutated[value.Id()] || slices.Contains(t.ids[:t.count], value.Id()) {
			return nil, t
		}
		t.ids[t.count] = value.Id()
		t.count++
		// Charge the size of reused syntax, including cooked string literals.
		f.remaining -= int(value.EndByte() - value.StartByte())
		if f.remaining < 0 {
			return nil, t
		}
		n = value
	}
}

func (f *sourceFile) constantValue(n *sitter.Node) *sitter.Node {
	n, _ = f.resolveConst(n, constTrail{})
	return n
}

func (f *sourceFile) recordWrite(n *sitter.Node) {
	n = unwrapExpr(n)
	for i := 0; i < maxDepth && (kind(n) == "member_expression" || kind(n) == "subscript_expression"); i++ {
		n = unwrapExpr(n.ChildByFieldName("object"))
	}
	if kind(n) == "identifier" {
		f.writes = append(f.writes, n)
	}
}

func (f *sourceFile) invalidateConstant(n *sitter.Node) {
	markNodeInvalid := func(node *sitter.Node) {
		if node == nil {
			return
		}
		if ref := f.importRefs[node.Id()]; ref.file != "" {
			f.mutatedImports[ref] = true
		}
		if ref, ok := f.nodeManifests[node.Id()]; ok && ref.declID != 0 {
			if f.mutatedManifests == nil {
				f.mutatedManifests = make(map[uintptr]bool)
			}
			f.mutatedManifests[ref.declID] = true
		}
		if ref, ok := f.exprManifests[node.Id()]; ok && ref.declID != 0 {
			if f.mutatedManifests == nil {
				f.mutatedManifests = make(map[uintptr]bool)
			}
			f.mutatedManifests[ref.declID] = true
		}
	}
	for i := 0; i < maxConstDepth && n != nil; i++ {
		markNodeInvalid(n)
		value := f.constRefs[n.Id()]
		if value == nil || f.mutated[value.Id()] {
			break
		}
		f.mutated[value.Id()] = true
		n = unwrapExpr(value)
	}
	markNodeInvalid(n)
}

func (f *sourceFile) gap(tool *model.ToolFact, reason string) {
	f.remaining -= 64 + len(f.path)
	f.result.UnresolvedRegistrations = append(f.result.UnresolvedRegistrations, model.UnresolvedRegistration{Path: f.path, Line: tool.DeclarationLocation.StartLine, Reason: reason})
}

func (f *sourceFile) description(tool *model.ToolFact, field string, n *sitter.Node, opaque bool) (*string, bool) {
	value := f.constString(n)
	if value == nil && n != nil {
		if expr := f.buildConstExpr(n, constTrail{}, 0, false); expr != nil {
			f.remaining -= 48
			f.pendingDescs = append(f.pendingDescs, pendingDesc{toolIdx: len(f.result.Tools), field: field, expr: expr})
			return nil, false
		}
	}
	if value == nil && (opaque || n != nil) {
		f.remaining -= 64 + len(tool.ToolID) + len(field)
		f.result.UnresolvedDescriptions = append(f.result.UnresolvedDescriptions, model.UnresolvedDescription{ToolID: tool.ToolID, Field: field})
		return nil, false
	}
	return value, true
}

func (f *sourceFile) register(n *sitter.Node, method string, handler binding, instance serverInstanceKey) {
	// At most five arguments belong to any official overload.
	var args []*sitter.Node
	for arg := range children(n.ChildByFieldName("arguments")) {
		args = append(args, arg)
		if len(args) > 5 {
			break
		}
	}
	var nameNode *sitter.Node
	var name *string
	if len(args) > 0 {
		nameNode = args[0]
		name = f.constString(nameNode)
	}
	tool := f.newToolExpr(n, nameNode, name)
	tool.ServerID = tsServerGroupID(instance, f.path)
	if len(args) < 2 || len(args) > 5 {
		f.ambiguous(&tool, true)
	} else {
		f.targets[len(f.result.Tools)] = f.handlerReference(handler)
		switch {
		case method == "tool":
			f.overload(&tool, args[1:len(args)-1])
		case len(args) == 3:
			f.readConfig(&tool, f.object(f.constantValue(args[1])), "inputSchema", false)
		default:
			f.ambiguous(&tool, true)
		}
	}
	f.result.Tools = append(f.result.Tools, tool)
}

func (f *sourceFile) newToolExpr(siteNode, nameNode *sitter.Node, name *string) model.ToolFact {
	site := f.location(siteNode)
	tool := model.ToolFact{DeclarationLocation: site, SourceLocation: site, DescriptionResolved: true}
	ordinal := 0
	if name != nil {
		tool.Name = *name
		f.counts[*name]++
		ordinal = f.counts[*name]
	} else {
		var nameExpr *constExpr
		if nameNode != nil {
			nameExpr = f.buildToolNameExpr(nameNode, constTrail{}, 0, false)
		}
		if nameExpr != nil {
			f.pendingToolNames[len(f.result.Tools)] = nameExpr
		} else {
			f.unresolvedToolNames[len(f.result.Tools)] = true
			f.gap(&tool, "computed_name")
		}
		f.unnamed++
		ordinal = f.unnamed
	}
	tool.ToolID = model.ToolIDForLanguage(f.lang, f.path, name, ordinal)
	f.remaining -= 256 + len(tool.ToolID)
	return tool
}
