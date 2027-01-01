// Package python extracts static MCP tool metadata from an ingest snapshot.
package python

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"iter"
	"maps"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	sitter "github.com/tree-sitter/go-tree-sitter"
	grammar "github.com/tree-sitter/tree-sitter-python/bindings/go"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

const (
	maxDepth    = 512
	fileTimeout = 5 * time.Second
)

type Result = facts.Result

// Extract reads only the bounded, private snapshot. A file that cannot be
// parsed contributes a coverage record and never publishes partial facts.
func Extract(ctx context.Context, snap *ingest.Snapshot) (Result, error) {
	return ExtractWithMatches(ctx, snap, nil)
}

func loadSnapshotManifests(snap *ingest.Snapshot) (map[string][]byte, error) {
	if snap == nil {
		return nil, nil
	}
	return loadManifestFiles(snap.Root(), snap.ManifestFiles)
}

func loadManifestFiles(root *os.Root, manifestFiles []string) (map[string][]byte, error) {
	if root == nil || len(manifestFiles) == 0 {
		return nil, nil
	}
	out := make(map[string][]byte, len(manifestFiles))
	for _, rel := range manifestFiles {
		info, err := root.Lstat(rel)
		if err != nil {
			return nil, fmt.Errorf("stat snapshot manifest %q: %w", rel, err)
		}
		if !info.Mode().IsRegular() || info.Size() > facts.MaxToolManifestBytes {
			continue
		}
		file, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, fmt.Errorf("open snapshot manifest %q: %w", rel, err)
		}
		data, readErr := io.ReadAll(io.LimitReader(file, facts.MaxToolManifestBytes+1))
		closeErr := file.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read snapshot manifest %q: %w", rel, readErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close snapshot manifest %q: %w", rel, closeErr)
		}
		if len(data) <= facts.MaxToolManifestBytes {
			out[rel] = data
		}
	}
	return out, nil
}

// ExtractWithMatches joins engine spans while each snapshot file's CST is open.
func ExtractWithMatches(ctx context.Context, snap *ingest.Snapshot, matches []opengrep.SinkMatch) (Result, error) {
	var files []string
	for _, path := range snap.Files {
		if lang, _ := ingest.LanguageForPath(path); lang == model.LangPython {
			files = append(files, path)
		}
	}
	manifests, err := loadSnapshotManifests(snap)
	if err != nil {
		return Result{}, err
	}
	return ExtractFilesWithManifests(ctx, snap.Root(), files, matches, manifests)
}

var pythonLanguage = sync.OnceValue(func() *sitter.Language {
	return sitter.NewLanguage(grammar.Language())
})

// ExtractFiles processes the Python partition of a snapshot manifest.
func ExtractFiles(ctx context.Context, root *os.Root, files []string, matches []opengrep.SinkMatch) (Result, error) {
	return ExtractFilesWithManifests(ctx, root, files, matches, nil)
}

// ExtractFilesWithManifests consumes pre-read ManifestFiles bytes under the
// same offline snapshot boundary as source files.
func ExtractFilesWithManifests(ctx context.Context, root *os.Root, files []string, matches []opengrep.SinkMatch, manifests map[string][]byte) (Result, error) {
	byFile := make(map[string][]opengrep.SinkMatch)
	bySource := make(map[string][]opengrep.SinkMatch)
	hasContractSinks := false
	for _, m := range matches {
		if !m.IsTaintRule() {
			hasContractSinks = true
		}
		byFile[m.Span.Path] = append(byFile[m.Span.Path], m)
		if m.IsTaintRule() && len(m.TaintTrace) > 0 {
			bySource[m.TaintTrace[0].Path] = append(bySource[m.TaintTrace[0].Path], m)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	lang := pythonLanguage()
	modules := snapshotModules(files)
	summaries := make(map[string]*moduleSummary, len(files))
	parseErrors := make(map[string]string)

	type parsedFile struct {
		summary *moduleSummary
		reason  string
		err     error
	}
	parsed := make([]parsedFile, len(files))
	parseOne := func(p *sitter.Parser, idx int) {
		path := files[idx]
		if err := ctx.Err(); err != nil {
			parsed[idx].err = err
			return
		}
		data, err := root.ReadFile(path)
		if err != nil {
			parsed[idx].err = fmt.Errorf("read snapshot %q: %w", path, err)
			return
		}
		summary := &moduleSummary{
			path:               path,
			remaining:          max(64<<10, 8*len(data)),
			dispatches:         make(map[serverInstanceKey]*dispatchSummary),
			resourceDispatches: make(map[serverInstanceKey]*resourceDispatch),
			promptDispatches:   make(map[serverInstanceKey]*promptDispatch),
			provisionalLows:    make(map[serverInstanceKey]*provisionalLowSummary),
			fnReturnOrigins:    make(map[uint64]serverOrigin),
			fnReturnConflict:   make(map[uint64]bool),
			fnDeclaredKinds:    make(map[uint64]serverKind),
			fnParamNames:       make(map[uint64][]string),
			classCtors:         make(map[uint64]uint64),
			typedParamSlots:    make(map[serverInstanceKey]propParamSlot),
		}
		f := sourceFile{
			moduleSummary:    summary,
			data:             data,
			modules:          modules,
			rawSinks:         byFile[path],
			sourceSinks:      bySource[path],
			hasContractSinks: hasContractSinks,
			manifests:        manifests,
		}
		if reason := f.parse(ctx, p); reason != "" {
			parsed[idx].reason = reason
			return
		}
		parsed[idx].summary = summary
	}

	workers := min(runtime.NumCPU(), len(files))
	if workers <= 1 || len(files) < 4 {
		p := sitter.NewParser()
		defer p.Close()
		if err := p.SetLanguage(lang); err != nil {
			return Result{}, fmt.Errorf("initialize Python grammar: %w", err)
		}
		for i := range files {
			parseOne(p, i)
			if parsed[i].err != nil {
				return Result{}, parsed[i].err
			}
		}
	} else {
		work := make(chan int, len(files))
		for i := range files {
			work <- i
		}
		close(work)
		initErrs := make([]error, workers)
		var wg sync.WaitGroup
		for w := range workers {
			wg.Add(1)
			go func(workerID int) {
				defer wg.Done()
				p := sitter.NewParser()
				defer p.Close()
				if err := p.SetLanguage(lang); err != nil {
					initErrs[workerID] = fmt.Errorf("initialize Python grammar: %w", err)
					return
				}
				for idx := range work {
					if ctx.Err() != nil {
						parsed[idx].err = ctx.Err()
						return
					}
					parseOne(p, idx)
				}
			}(w)
		}
		wg.Wait()
		for _, err := range initErrs {
			if err != nil {
				return Result{}, err
			}
		}
	}

	for i, path := range files {
		if parsed[i].err != nil {
			return Result{}, parsed[i].err
		}
		if parsed[i].reason != "" {
			parseErrors[path] = parsed[i].reason
			continue
		}
		summaries[path] = parsed[i].summary
	}
	applyDecoratorFactories(ctx, summaries)
	resolveCrossFileSubclasses(summaries)
	propagateServers(ctx, files, summaries)
	for _, path := range files {
		if s := summaries[path]; s != nil {
			s.expandPendingLoops(summaries)
		}
	}
	for _, path := range files {
		if s := summaries[path]; s != nil {
			s.resolvePendingConsts(summaries)
		}
	}
	applyServerMounts(summaries)
	globalDispatches, globalResources := buildGlobalDispatchMaps(files, summaries)
	globalPromptDispatches, globalPromptListings := buildGlobalPromptDispatches(files, summaries)
	for _, path := range files {
		if s := summaries[path]; s != nil {
			if s.pruneCrossFileReaderOnly(globalResources) {
				s.recomputeResourceIDs()
			}
		}
	}
	var result Result
	taintPaths := make(map[string]bool)
	var transportSummaries []facts.TransportModuleSummary
	transportBudget := 0
	for _, path := range files {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		reason := parseErrors[path]
		if reason == "" {
			part, ok := summaries[path].link(ctx, summaries, globalDispatches, globalResources, globalPromptDispatches, globalPromptListings)
			if ok {
				result.Merge(part)
				maps.Copy(taintPaths, summaries[path].taintPaths)
				transportSummaries = append(transportSummaries, summaries[path].transportSummary)
				transportBudget += max(64<<10, summaries[path].remaining)
				continue
			}
			reason = "resource_limit"
		}
		result.ParseErrors = append(result.ParseErrors, model.ParseError{Path: path, Engine: string(model.SourceTreeSitter), Reason: reason})
	}
	if len(transportSummaries) > 0 {
		result.Transports = facts.LinkTransports(ctx, transportSummaries, &transportBudget)
		if transportBudget < 0 && ctx.Err() == nil {
			result.ParseErrors = append(result.ParseErrors, model.ParseError{Engine: string(model.SourceTreeSitter), Reason: "resource_limit"})
		}
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	for _, path := range slices.Sorted(maps.Keys(taintPaths)) {
		result.ParseErrors = append(result.ParseErrors, model.ParseError{Path: path, Engine: "opengrep", Reason: "unresolved_taint_parameter"})
	}
	sortPyChainFacts(&result)
	return result, nil
}

type filteredStaticState struct {
	dictAssigned   bool
	filterAssigned bool
	invalid        bool
}

type pendingClassMethod struct {
	fn     *functionSummary
	bodyID uintptr
}

type classInstanceLoopCtx struct {
	keyVar  string
	valVar  string
	entries map[string]classRef
}

type classLoopNarrow struct {
	key      string
	classRef classRef
}

type sourceFile struct {
	*moduleSummary
	rootNode       *sitter.Node
	rawSinks       []opengrep.SinkMatch
	sourceSinks    []opengrep.SinkMatch
	callSinks      map[uintptr][]indexedSink
	exprSinks      map[uintptr][]indexedSink
	bodySinks      map[uintptr][]opengrep.SinkMatch
	bodySinkSlots  map[uintptr][]facts.Slot
	graphs         map[uintptr]*facts.FunctionSummary
	bodyRouters    map[uintptr]*routerSummary
	fnDefsByID     map[uint64]*functionDef
	fnSummaries    map[uint64]*functionSummary
	allHandlerMaps []*handlerMapExpr
	allLoopColls   []*loopCollectionExpr

	data       []byte
	modules    map[string]string
	manifests  map[string][]byte
	helperRefs []helperReference

	handlers                 []handlerUse
	lowHandlers              map[uintptr]lowHandler
	listings                 []listedTool
	resourceLists            map[uintptr]bool
	resourceReaders          []*sitter.Node
	transports               facts.TransportIndex
	transportRouteHandlers   map[uintptr]bool
	transportSharedChecks    []func()
	samplingChecks           []func()
	authRouteFunctionIDs     map[uintptr]bool
	authRouteFunctionNames   map[string]bool
	pyWebSocketRouteBodies   map[uintptr]bool
	pyWebSocketRouteParents  map[uintptr]uintptr
	pyWebSocketContextBodies map[uintptr]bool
	pyWebSocketSiteByHandler map[uintptr]uintptr
	pyFunctionNodes          map[string]*sitter.Node
	cliWildcardAllowedHosts  bool
	methodWrites             map[uintptr]map[string]bool
	classFieldWrites         map[uintptr]map[string]bool
	initFieldSeen            map[uintptr]map[string]bool
	unstable                 map[string]bool
	filteredStatic           map[string]bool
	filteredStaticStates     map[string]*filteredStaticState
	localWrites              map[uintptr]map[string]bool
	serverClasses            map[uintptr]serverKind
	wrapperClasses           map[uintptr]*fastWrapperClass
	pendingClassMethods      []pendingClassMethod
	lowListBuilds            map[uintptr]map[string]*toolListExpr
	lowInstances             map[uintptr]*lowServer
	instanceIDs              map[uintptr]uint64
	nextInstanceID           uint64
	nextProvisionalID        uint64
	fnIDs                    map[uintptr]uint64
	nextFnID                 uint64
	fnTransportReturn        map[uint64]uintptr
	fnTransportConf          map[uint64]bool
	classIDs                 map[uintptr]uint64
	nextClassID              uint64
	activeProvKey            serverInstanceKey
	provisionalGaps          map[serverInstanceKey][]model.UnresolvedRegistration
	forwardServerCalls       []forwardServerCall
	sdkLine                  int
	listLine                 int
	callLine                 int
	settingsHostMutated      bool
	settingsHostRHS          []*sitter.Node
	hasContractSinks         bool
	contractProofs           map[uintptr]*contractCallProof
	contractCallArgs         map[uintptr][]facts.ContractArg
	decoratorFactoryFns      map[uintptr]bool
	dictKeyHelperFns         map[uintptr]bool
	chainBodies              map[uintptr]*chainBodySummary
	pyDeclaredGlobals        map[uintptr]map[string]bool
	pyGlobalNames            map[string]bool
}

func (f *sourceFile) parse(ctx context.Context, p *sitter.Parser) string {
	if !utf8.Valid(f.data) {
		return "invalid_utf8"
	}
	if bytes.IndexByte(f.data, 0) >= 0 {
		return "nul_byte"
	}
	ctx, cancel := context.WithTimeout(ctx, fileTimeout)
	defer cancel()
	// The native timeout also bounds error recovery between input reads.
	p.SetTimeoutMicros(uint64(fileTimeout / time.Microsecond))
	defer p.Reset()
	// The binding retains every input chunk until the parse returns.
	// Bound repeated reads as well as the original snapshot file.
	readBudget := 16 << 20
	tree := p.ParseWith(func(offset int, _ sitter.Point) []byte {
		if offset >= len(f.data) || ctx.Err() != nil {
			return nil
		}
		chunk := f.data[offset:min(offset+64<<10, len(f.data))]
		readBudget -= len(chunk)
		if readBudget < 0 {
			return nil
		}
		return chunk
	}, nil)
	if tree != nil {
		defer tree.Close()
	}
	if readBudget < 0 {
		return "resource_limit"
	}
	if tree == nil || ctx.Err() != nil {
		return "timeout"
	}
	root := tree.RootNode()
	if root.HasError() {
		return "syntax_error"
	}
	f.rootNode = root
	if reason := f.indexSinks(ctx, root); reason != "" {
		return reason
	}
	if f.hasContractSinks {
		if reason := f.indexContractProvenance(ctx, root); reason != "" {
			return reason
		}
	}
	cursor := root.Walk()
	defer cursor.Close()
	f.pyFunctionNodes = make(map[string]*sitter.Node)
	for stmt := range children(root) {
		if stmt.Kind() == "decorated_definition" {
			stmt = stmt.ChildByFieldName("definition")
		}
		if stmt != nil && stmt.Kind() == "function_definition" {
			if name := stmt.ChildByFieldName("name"); name != nil {
				f.pyFunctionNodes[f.text(name)] = stmt
			}
		}
	}
	f.graphs = make(map[uintptr]*facts.FunctionSummary)
	f.locations = make(map[model.Location]*facts.FunctionSummary)
	f.bodyRouters = make(map[uintptr]*routerSummary)
	f.fnDefsByID = make(map[uint64]*functionDef)
	f.fnTransportReturn = make(map[uint64]uintptr)
	f.fnTransportConf = make(map[uint64]bool)
	f.lowHandlers = make(map[uintptr]lowHandler)
	f.serverClasses = make(map[uintptr]serverKind)
	f.wrapperClasses = make(map[uintptr]*fastWrapperClass)
	f.lowInstances = make(map[uintptr]*lowServer)
	f.resourceLists = make(map[uintptr]bool)
	f.methodWrites = make(map[uintptr]map[string]bool)
	f.classFieldWrites = make(map[uintptr]map[string]bool)
	f.initFieldSeen = make(map[uintptr]map[string]bool)
	f.unstable = make(map[string]bool)
	f.filteredStatic = make(map[string]bool)
	f.filteredStaticStates = make(map[string]*filteredStaticState)
	f.lowListBuilds = make(map[uintptr]map[string]*toolListExpr)
	f.localWrites = make(map[uintptr]map[string]bool)
	f.chainBodies = make(map[uintptr]*chainBodySummary)
	f.pyDeclaredGlobals = make(map[uintptr]map[string]bool)
	f.pyGlobalNames = make(map[string]bool)
	if f.dispatches == nil {
		f.dispatches = make(map[serverInstanceKey]*dispatchSummary)
	}
	if f.resourceDispatches == nil {
		f.resourceDispatches = make(map[serverInstanceKey]*resourceDispatch)
	}
	if f.promptDispatches == nil {
		f.promptDispatches = make(map[serverInstanceKey]*promptDispatch)
	}
	if f.provisionalLows == nil {
		f.provisionalLows = make(map[serverInstanceKey]*provisionalLowSummary)
	}
	if f.fnReturnOrigins == nil {
		f.fnReturnOrigins = make(map[uint64]serverOrigin)
	}
	if f.fnReturnConflict == nil {
		f.fnReturnConflict = make(map[uint64]bool)
	}
	if f.fnDeclaredKinds == nil {
		f.fnDeclaredKinds = make(map[uint64]serverKind)
	}
	if f.fnParamNames == nil {
		f.fnParamNames = make(map[uint64][]string)
	}
	if f.classCtors == nil {
		f.classCtors = make(map[uint64]uint64)
	}
	if f.typedParamSlots == nil {
		f.typedParamSlots = make(map[serverInstanceKey]propParamSlot)
	}
	globalWrites := make(map[string]bool)
	if reason := f.indexWrites(ctx, root, globalWrites, 0, true); reason != "" {
		return reason
	}
	f.finalizeFilteredStatic()
	maps.Copy(globalWrites, f.unstable)
	for name, active := range f.filteredStatic {
		if active && !f.unstable[name] {
			globalWrites[name] = false
		}
	}
	global := &scope{names: make(map[string]binding), writes: globalWrites}
	if reason := f.walk(ctx, cursor, 0, global, walkState{}); reason != "" {
		return reason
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
	f.finalizeClassMethods()
	if f.cliWildcardAllowedHosts {
		f.transports.MarkWildcardAllowedHosts()
	}
	f.resolveForwardServerCalls(global)
	if f.sdkLine != 0 {
		f.recordIndicator(f.sdkLine, facts.MCPNoTools)
	}
	if f.listLine != 0 && f.callLine != 0 {
		f.recordIndicator(max(f.listLine, f.callLine), facts.MCPManualDispatch)
	}
	f.exportTransports(global)
	f.transportSummary = f.transports.ExportSummary(f.path, model.LangPython)
	if ctx.Err() != nil {
		return "timeout"
	}
	if f.remaining < 0 || !f.finishResourceCoverage() {
		return "resource_limit"
	}
	if !f.indexInterfile(ctx, root) || !f.resolveHelpers(ctx) || !f.finishHandlers(ctx) || !f.finalizePendingFactoryTools() || !f.summarizeExports(ctx, global) {
		if ctx.Err() != nil {
			return "timeout"
		}
		return "resource_limit"
	}
	return ""
}

// The cursor visits siblings in linear time and recursion stops at maxDepth.
func (f *sourceFile) walk(ctx context.Context, c *sitter.TreeCursor, depth int, env *scope, state walkState) string {
	if depth > maxDepth {
		return "depth_exceeded"
	}
	if ctx.Err() != nil {
		return "timeout"
	}
	n := c.Node()
	if hits := f.exprSinks[n.Id()]; len(hits) > 0 {
		if !f.observeExprSinks(n, env, state, hits) {
			return "resource_limit"
		}
	}
	switch n.Kind() {
	case "import_from_statement", "import_statement":
		if !f.bindImport(n, env) {
			return "resource_limit"
		}
	case "if_statement":
		return f.walkIfStatement(ctx, c, depth, env, state)
	case "delete_statement":
		for target := range children(n) {
			if target.Kind() == "identifier" {
				env.bind(f.text(target), binding{})
			}
			f.setServerField(target, env, binding{})
		}
	case "global_statement":
		if fn := nearestPyFunction(n); fn != nil {
			if f.pyDeclaredGlobals == nil {
				f.pyDeclaredGlobals = make(map[uintptr]map[string]bool)
			}
			set := f.pyDeclaredGlobals[fn.Id()]
			if set == nil {
				set = make(map[string]bool)
				f.pyDeclaredGlobals[fn.Id()] = set
			}
			for name := range children(n) {
				ident := f.text(name)
				set[ident] = true
				if f.pyGlobalNames == nil {
					f.pyGlobalNames = make(map[string]bool)
				}
				f.pyGlobalNames[ident] = true
			}
		}
	case "augmented_assignment":
		left := n.ChildByFieldName("left")
		f.recordPyChainAssignment(n, left, n.ChildByFieldName("right"), env, state)
		if left.Kind() == "identifier" {
			env.bind(f.text(left), binding{})
		}
		f.setServerField(left, env, binding{})
	case "assignment":
		f.inspectWIFAssignment(n, env)
		left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
		f.inspectPySamplingAssignment(n, left, right, env)
		f.inspectPyConsentCookieAssign(n, left, right, env)
		f.recordPyChainAssignment(n, left, right, env, state)
		if left.Kind() == "attribute" {
			f.inspectPySessionAttributeAssignment(left, right, env)
			b := f.fieldAssignment(n, env)
			if right != nil {
				if dict, ok := f.classInstanceDictValue(right, env); ok {
					b.instanceDict = dict
				}
			}
			f.setServerField(left, env, b)
		}
		if left.Kind() == "subscript" {
			f.responseHeaderAssign(left, right, env, state.body)
		}
		if left.Kind() == "pattern_list" || left.Kind() == "tuple_pattern" {
			if key, _ := f.derivedHeaderInfo(right, env, 0); key != "" && key != "origin" && key != "host" {
				for target := range children(left) {
					if target.Kind() == "identifier" {
						if ident := f.text(target); ident != "_" {
							env.bind(ident, binding{header: key})
						}
					}
				}
			}
		}
		if left.Kind() == "identifier" {
			name := f.text(left)
			filterReassign := env.parent == nil && moduleStatement(n.Parent()) &&
				f.filteredStatic[name] && right != nil && f.isFilterCallOn(right, name)
			if right != nil && right.Kind() == "call" {
				callee := right.ChildByFieldName("function")
				args := right.ChildByFieldName("arguments")
				app := firstChild(args)
				if kw := f.keyword(args, "app"); kw != nil {
					app = kw
				}
				appID := f.transportNode(app, env)
				f.transports.WrapImport(f.transportSymbol(callee, env), appID, right.Id())
				if callee != nil && callee.EndByte()-callee.StartByte() <= 256 && knownAppWrapper(env.resolve(f.text(callee))) {
					f.transports.Mount(appID, right.Id())
				}
				if mwBody := f.middlewareClassBody(callee, env); mwBody != 0 {
					f.transports.Options(right.Id())
					f.transports.Middleware(right.Id(), mwBody)
					f.transports.Mount(appID, right.Id())
					if sym := f.transportSymbol(app, env); sym.File != "" {
						f.transports.MountImport(sym, right.Id())
					}
				}
			}
			b := f.serverValue(right, env)
			isModStmt := env.parent == nil && moduleStatement(n.Parent())
			if isModStmt && !f.unstable[name] {
				if right != nil && right.Kind() == "identifier" {
					prev := env.lookup(f.text(right))
					if prev.constDepth < 4 {
						b.constant, b.constDepth = prev.constant, prev.constDepth+1
						if prev.constVal != nil {
							b.constVal = prev.constVal
						} else if prev.imported.file != "" {
							b.constVal = &constExpr{kind: constExprImport, ref: prev.imported}
						}
						b.promptConstVal = prev.promptConstVal
					} else {
						b.constDepth = prev.constDepth + 1
					}
					if prev.moduleList != nil && !f.unstable[f.text(right)] {
						b.moduleList = prev.moduleList
						b.export = true
					}
					if prev.staticKeys != nil && !f.unstable[f.text(right)] {
						b.staticKeys = prev.staticKeys
						b.export = true
					}
				} else {
					b.constant, b.constDepth = f.literal(right), 1
					b.constVal = f.buildConstExpr(right, env)
					b.promptConstVal = f.buildPromptConstExpr(right, env)
				}
				if b.serverKind() != unknownServer || b.origin.kind != originNone || b.constVal != nil || b.promptConstVal != nil || b.imported.file != "" {
					b.export = true
				}
			} else if !isModStmt && !env.writes[name] && right != nil {
				b.constVal = f.buildConstExpr(right, env)
				b.promptConstVal = f.buildPromptConstExpr(right, env)
			}
			if right != nil && right.Kind() == "identifier" && n.Parent().Parent().Kind() == "block" &&
				n.Parent().Parent().Parent().Kind() == "function_definition" {
				previous := env.lookup(f.text(right))
				b.fn = previous.fn
			}
			if right != nil && (right.Kind() == "identifier" || right.Kind() == "attribute" || right.Kind() == "parenthesized_expression") {
				if kind := f.serverType(right, env); kind != unknownServer {
					b.subclass = kind
					b.origin = serverOrigin{}
					b.low = nil
					b.qualified = ""
				}
			}
			if typeNode := n.ChildByFieldName("type"); typeNode != nil {
				if kind := f.typeVarServerKind(typeNode, env, 0); kind != unknownServer &&
					(b.subclass == unknownServer || b.subclass == kind) {
					b.subclass = kind
				}
			}
			if b.subclass != unknownServer && isModStmt && !f.unstable[name] {
				b.export = true
			}
			if right != nil && state.body != 0 {
				owner := f.graphs[state.body]
				if state.low.body != 0 {
					owner = f.graphs[state.low.body]
				}
				if slot := f.sourceSlot(right, env, owner); slot.Position != 0 {
					b.slot, b.owner = slot, owner
				} else if owner != nil {
					switch right.Kind() {
					case "binary_operator", "string", "concatenated_string", "call", "attribute":
						if slot, ok := f.pyResolveOwnerSlotExpr(right, env, owner); ok {
							b.slot, b.owner = slot, owner
						}
					}
				}
			}
			b.transportNode = f.transportNode(right, env)
			b.transportImport = f.transportSymbol(right, env)
			b.moduleScoped = env.parent == nil
			f.annotatePyTransportBinding(&b, right, env)
			if right != nil && right.Kind() == "identifier" {
				b.middlewareClass = env.lookup(f.text(right)).middlewareClass
			}
			if b.transportImport.File != "" && right != nil && right.Kind() == "call" {
				b.transportNode = right.Id()
				f.transports.InheritImport(right.Id(), b.transportImport)
			}
			if envHost, ok := f.envDefaultHost(right, env); ok {
				b.envDefaultHost = envHost
			}
			b.header, b.headerParts = f.derivedHeaderInfo(right, env, 0)
			b.requestPath = f.isRequestPathExpr(right, env)
			if right != nil {
				b.emptyEnvSecret = f.pyEmptyEnvSecret(right, env, 0)
				if b.emptyEnvSecret {
					b.emptyEnvSecretNode = right
				}
				if key, loc := f.pyQueryTokenExpr(right, env, 0); loc != nil {
					b.queryTokenKey, b.queryTokenLoc = key, f.location(loc)
				}
				b.queryParamsAlias = f.isPyQueryParamsExpr(right, env)
				b.configuredValue = f.pyIsConfiguredEnvOrConfigValue(right, env, 0)
			}
			if right != nil {
				if kind, follow := f.httpClientValue(right, env); kind != "" {
					b.httpClient, b.httpFollowRedir = kind, follow
				}
			}
			if !env.writes[name] {
				b.dispatchLookup = f.observePyLookupBinding(right, env, state)
			}
			if right != nil && ((isModStmt && !f.unstable[name]) || (!isModStmt && !env.writes[name])) {
				if inst := f.classInstanceValue(right, env); inst.local != nil || inst.imported.file != "" {
					b.instanceClass = inst
					if isModStmt {
						b.export = true
					}
				} else if right.Kind() == "identifier" && !f.isVarMutated(f.text(right), env) {
					if prev := env.lookup(f.text(right)); prev.class != nil {
						b.class = prev.class
						if isModStmt {
							b.export = true
						}
					}
				}
			}
			if right != nil && ((isModStmt && !f.unstable[name]) || (!isModStmt && !env.writes[name])) {
				switch right.Kind() {
				case "list", "tuple", "binary_operator", "call", "subscript":
					if tl := f.buildToolListExpr(right, env, 0); tl != nil {
						b.toolList = tl
						if isModStmt {
							b.export = true
						}
					}
					if lc := f.buildLoopCollectionExpr(right, env, 0); lc != nil {
						b.loopColl = lc
						f.allLoopColls = append(f.allLoopColls, lc)
						if isModStmt {
							b.export = true
						}
					}
					if ml := f.buildModuleListExpr(right, env, 0); ml != nil && !env.writes[name] {
						b.moduleList = ml
						if isModStmt {
							b.export = true
						}
					}
				case "dictionary":
					if desc := f.descriptorFromManifestDict(right, env); desc != nil {
						b.tool = desc
						if isModStmt {
							b.export = true
						}
					}
					if hm := f.buildHandlerMapExpr(right, env, 0); hm != nil {
						b.handlerMap = hm
						f.allHandlerMaps = append(f.allHandlerMaps, hm)
						if isModStmt {
							b.export = true
						}
					}
					if dict, ok := f.classInstanceDictValue(right, env); ok {
						b.instanceDict = dict
						if isModStmt {
							b.export = true
						}
					}
					if sk := f.buildStaticKeyDictExpr(right, env, 0); sk != nil {
						if !isModStmt {
							sk.unstable = env.writes[name]
						} else {
							sk.unstable = f.unstable[name]
						}
						b.staticKeys = sk
						if isModStmt && !sk.unstable {
							b.export = true
						}
					}
				}
			}
			if (isModStmt && !f.unstable[name]) || (!isModStmt && !env.writes[name]) {
				b.configStrings = f.configStringList(right, env, 0)
			}
			if !f.bindToolAssignment(&b, n, right, env, name) {
				return "resource_limit"
			}
			if filterReassign {
				prev := env.lookup(name)
				prev.export = true
				b = prev
			}
			b.toolDecorator = f.isToolDecoratorExpr(right, env)
			if right != nil {
				if u := unwrapPyExpr(right); u != nil && u.Kind() == "lambda" {
					b.callback = u
				} else if u != nil && u.Kind() == "identifier" {
					if prev := env.lookup(f.text(u)); prev.callback != nil {
						b.callback = prev.callback
					}
				}
				if fn := nearestPyFunction(n); fn != nil {
					f.annotatePyChainBinding(&b, right, env, state, fn, f.pyFunctionParams(fn))
				}
			}
			env.bind(name, b)
		}
	case "as_pattern":
		if n.Parent() != nil && n.Parent().Kind() == "with_item" {
			target := n.ChildByFieldName("alias")
			if target != nil && target.Kind() == "as_pattern_target" {
				target = firstChild(target)
			}
			if target != nil && target.Kind() == "identifier" {
				var b binding
				if kind, follow := f.httpClientValue(firstChild(n), env); kind != "" {
					b.httpClient, b.httpFollowRedir = kind, follow
				}
				env.bind(f.text(target), b)
			}
		}
	case "for_statement":
		if state.low.list && state.low.server != nil && !state.loop {
			f.recordClassRegistryAppendLoop(n, env, state)
		}
		if !state.loop {
			state.staticLoop = f.matchStaticForLoop(n, env)
			state.moduleLoop = f.matchModuleForLoop(n, env)
			state.keyLoop = f.matchKeyDictForLoop(n, env)
			state.classLoop = f.matchClassInstanceLoop(n, env)
		} else {
			state.staticLoop = nil
			state.moduleLoop = nil
			state.keyLoop = nil
			state.classLoop = nil
		}
		state.loop = true
		if target := n.ChildByFieldName("left"); target != nil {
			switch target.Kind() {
			case "identifier":
				env.bind(f.text(target), binding{})
			case "pattern_list", "tuple_pattern", "list_pattern":
				for child := range children(target) {
					if child.Kind() == "identifier" {
						env.bind(f.text(child), binding{})
					}
				}
			}
		}
		if state.classLoop != nil {
			env.bind(state.classLoop.keyVar, binding{})
			env.bind(state.classLoop.valVar, binding{})
		}
	case "while_statement", "list_comprehension", "set_comprehension", "dictionary_comprehension", "generator_expression":
		if n.Kind() == "while_statement" {
			f.inspectPySamplingLoop(n, env)
		}
		state.loop = true
		state.staticLoop = nil
		state.keyLoop = nil
	case "call":
		f.transportCall(n, env, state.body)
		f.inspectPySamplingCall(n, env)
		f.inspectPyConsentCookieCall(n, env)
		f.inspectPyQueryTokenExtraction(n, env)
		if !f.recordInstructions(n, env) {
			return "resource_limit"
		}
		f.observeServerCall(n, env, state)
		f.observeServerMount(n, env)
		f.observePyRouterCall(n, env, state)
		if !f.handleImperativeLowDecorator(n, env, state.loop) || !f.observeSinks(n, env, state) || !f.addTool(n, env, state) || !f.addResource(n, env, state.loop) || !f.observeHelper(n, env, state) {
			return "resource_limit"
		}
		f.recordPyChainCall(n, env, state)
	case "dictionary":
		f.inspectOAuthDict(n, env)
	case "attribute":
		f.recordPyChainAttribute(n, env, state)
	case "string":
		f.recordDispatchLiteral(n)
		f.inspectWIFString(n)
		if value := f.literal(n); value != nil && facts.IsOAuthDiscoveryRoute(*value) {
			f.oauthScope = true
		}
		f.observeCLIAllowedHosts(n)
	case "identifier":
		b := env.lookup(f.text(n))
		if b.header != "" {
			f.headerGuard(n, state.body, b.header, b.headerParts, env)
		}
		if b.queryTokenKey != "" {
			f.inspectPyQueryTokenReference(n, b, env)
		}
	case "subscript":
		f.headerGuard(n, state.body, f.headerName(n, env), false, env)
		f.inspectPyQueryTokenExtraction(n, env)
	case "decorator":
		if !f.decorator(n, env, state.loop) {
			return "resource_limit"
		}
	case "return_statement":
		if !state.low.list && !state.low.resource {
			if !f.recordManualJSONRPCListReturn(n, env) {
				return "resource_limit"
			}
		}
		if state.factory != nil {
			f.recordFactoryTransportReturn(state.factory.id, firstChild(n), env)
			retVal := f.serverValue(firstChild(n), env)
			state.factory.observeReturn(retVal.serverKind())
			fnID := state.factory.id
			if !f.fnReturnConflict[fnID] {
				var retOrigin serverOrigin
				switch {
				case retVal.serverKind() != unknownServer:
					retOrigin = serverOrigin{kind: originConcrete, role: retVal.serverKind()}
				case retVal.origin.kind == originConcrete || retVal.origin.kind == originImport || retVal.origin.kind == originFactoryCall:
					retOrigin = retVal.origin
				}
				if retOrigin.kind == originNone {
					if _, exists := f.fnReturnOrigins[fnID]; exists {
						delete(f.fnReturnOrigins, fnID)
						f.fnReturnConflict[fnID] = true
					}
				} else if prev, exists := f.fnReturnOrigins[fnID]; !exists {
					f.fnReturnOrigins[fnID] = retOrigin
				} else if prev.kind != retOrigin.kind || prev.role != retOrigin.role || prev.ref != retOrigin.ref || prev.localFnID != retOrigin.localFnID || prev.wrapper != retOrigin.wrapper {
					delete(f.fnReturnOrigins, fnID)
					f.fnReturnConflict[fnID] = true
				}
			}
		}
		switch {
		case state.low.promptList:
			if !f.promptListReturn(n, env, state) {
				return "resource_limit"
			}
		case state.low.resource && state.low.list:
			f.resourceLists[state.body] = true
			if !f.resourceReturn(n, env, state) {
				return "resource_limit"
			}
		case state.low.list:
			if !f.listReturn(n, env, state) {
				return "resource_limit"
			}
		case state.factory != nil:
			f.recordFunctionListing(state.factory, n, env)
			f.recordFunctionResourceListing(state.factory, n, env)
		}
	case "block":
		state, env = f.enterBlock(n, state, env)
	case "lambda":
		state = walkState{}
		env = &scope{parent: env, names: make(map[string]binding), writes: f.localWrites[n.Id()]}
	case "class_definition", "function_definition":
		state = walkState{}
		var b binding
		switch n.Kind() {
		case "class_definition":
			// Installed class-based HTTP middleware checks headers in dispatch()
			// or in a structurally verified raw ASGI __call__.
			for method := range children(n.ChildByFieldName("body")) {
				if method.Kind() == "decorated_definition" {
					method = method.ChildByFieldName("definition")
				}
				if method != nil && method.Kind() == "function_definition" && f.text(method.ChildByFieldName("name")) == "dispatch" {
					if body := method.ChildByFieldName("body"); body != nil {
						b.transportNode = body.Id()
						b.middlewareClass = true
					}
				}
			}
			if !b.middlewareClass {
				if bodyID := f.provenASGIAuthMiddleware(n, env); bodyID != 0 {
					b.transportNode = bodyID
					b.middlewareClass = true
					f.transports.Options(bodyID).Auth = true
				}
			}
			b.subclass = f.serverSubclass(n, env)
			b.baseClasses = f.classBaseClasses(n, env)
			f.serverClasses[n.Id()] = b.subclass
			b.classID = f.classID(n)
			b.export = env.parent == nil && moduleStatement(n)
			if isEnum, isDC := f.isEnumClass(n, env), f.isDataclass(n, env); isEnum || isDC {
				b.constVal = f.buildClassConstExpr(n, env, isEnum, isDC)
			}
		case "function_definition":
			f.transportDependencies(n, env)
			if f.isRawASGIHandler(n) {
				if body := n.ChildByFieldName("body"); body != nil {
					f.markPyRouteHandler(body.Id())
				}
			}
			b.fn = f.function(n, env)
			f.summarizeDecoratorDefinitions(n, env)
			f.fnDefsByID[b.fn.id] = b.fn
			b.fn.annotation = f.serverType(n.ChildByFieldName("return_type"), env)
			if b.fn.annotation != unknownServer {
				f.fnDeclaredKinds[b.fn.id] = b.fn.annotation
			}
			f.recordFunctionParams(b.fn.id, n, f.methodClass(n) != nil)
			state.factory = b.fn
			b.export = env.parent == nil && moduleStatement(n)
		}
		var classBases []classRef
		if n.Kind() == "class_definition" {
			classBases = f.classBases(n, env)
		}
		className := f.text(n.ChildByFieldName("name"))
		env.bind(className, b)
		parentScope := env
		env = &scope{parent: env, names: make(map[string]binding), writes: f.localWrites[n.Id()]}
		if n.Kind() == "class_definition" {
			var staticMethods map[string]*sitter.Node
			env.methods, staticMethods = f.indexMethods(n, env)
			cls := &classSummary{
				name:               className,
				file:               f.path,
				bases:              classBases,
				methods:            make(map[string]*functionSummary, len(env.methods)),
				staticMethods:      make(map[string]*functionSummary, len(staticMethods)),
				blockedMethods:     make(map[string]bool),
				constAttrs:         make(map[string]string),
				constMethods:       make(map[string]string),
				constSchemas:       make(map[string]*classSchemaSummary),
				instanceDictFields: make(map[string]map[string]classRef),
			}
			env.classSummary = cls
			cls.constAttrs = f.classConstAttrs(n, parentScope)
			for _, mName := range slices.Sorted(maps.Keys(env.methods)) {
				mNode := env.methods[mName]
				if mNode == nil {
					cls.blockedMethods[mName] = true
					continue
				}
				if !f.allowExpansion(32 + len(className) + len(mName)) {
					return "resource_limit"
				}
				fs, bodyID := f.classMethodSummary(mNode, cls, mName, env)
				if fs == nil {
					continue
				}
				cls.methods[mName] = fs
				if staticMethods[mName] == mNode {
					cls.staticMethods[mName] = fs
				}
				if bodyID != 0 {
					f.pendingClassMethods = append(f.pendingClassMethods, pendingClassMethod{fn: fs, bodyID: bodyID})
				}
				if val, ok := f.classConstMethodValue(mNode, cls, env); ok {
					cls.constMethods[mName] = val
				}
				if schema := f.classConstSchemaSummary(mNode, env); schema != nil {
					cls.constSchemas[mName] = schema
				}
			}
			for name := range f.methodWrites[n.Id()] {
				cls.blockedMethods[name] = true
				delete(cls.methods, name)
				delete(cls.staticMethods, name)
				delete(cls.constMethods, name)
				delete(cls.constSchemas, name)
			}
			entry := parentScope.names[className]
			entry.class = cls
			parentScope.bind(className, entry)
			env.fields = f.indexServerFields(n, env)
			cls.wrapper = f.detectFastWrapperClass(n, env)
			if cls.wrapper != nil {
				f.wrapperClasses[n.Id()] = cls.wrapper
			}
			if ctorID := f.classCtors[b.classID]; ctorID != 0 {
				entry := parentScope.names[className]
				entry.ctorFnID = ctorID
				parentScope.bind(className, entry)
			}
		}
		if params := n.ChildByFieldName("parameters"); params != nil {
			graph := f.graph(n)
			keywordOnly := false
			receiverClass := f.methodClass(n)
			signature := env.parent
			classMethod := receiverClass == nil && signature != nil && signature.classSummary != nil && f.methodDecoratorKind(n.Parent(), signature) == "classmethod"
			first := firstChild(params)
			fnID := uint64(0)
			if n.Kind() == "function_definition" {
				fnID = b.fn.id
			}
			paramPos := 0
			for param := range children(params) {
				switch param.Kind() {
				case "positional_separator":
					for i := range graph.Params {
						graph.Params[i].NoKeyword = true
					}
					continue
				case "keyword_separator":
					keywordOnly = true
					continue
				}
				if name := parameterName(param); name != nil {
					ident := f.text(name)
					if (receiverClass != nil || classMethod) && param.Id() == first.Id() {
						pb := binding{parameter: true}
						if classMethod {
							pb.class = signature.classSummary
						}
						env.names[ident] = pb
						continue
					}
					pattern := param
					if param.Kind() == "typed_parameter" {
						pattern = firstChild(param)
					}
					variadic := pattern.Kind() == "list_splat_pattern" || pattern.Kind() == "dictionary_splat_pattern"
					keywordOnly = keywordOnly || variadic
					graph.Params = append(graph.Params, facts.Formal{Name: ident, Span: *f.location(param), NoPositional: keywordOnly, NoKeyword: variadic})
					paramType := param.ChildByFieldName("type")
					pb := f.serverBinding(f.serverType(paramType, signature), param, env)
					if f.appsType(paramType, signature) {
						pb.appsExt = true
					}
					if pb.serverKind() == unknownServer && fnID != 0 {
						if ref := f.serverTypeSymbol(paramType, signature, 0); ref.file != "" {
							pb.origin = serverOrigin{kind: originImport, ref: ref}
						} else {
							pb.origin = serverOrigin{kind: originParam, fnID: fnID, paramIdx: paramPos}
						}
					} else if pb.low != nil && fnID != 0 {
						f.typedParamSlots[pb.low.key] = propParamSlot{file: f.path, fnID: fnID, paramIdx: paramPos}
					}
					pb.parameter, pb.owner, pb.slot = true, graph, facts.Slot{Position: len(graph.Params)}
					if inst := f.classTypeRef(param.ChildByFieldName("type"), signature, 0); inst.local != nil || inst.imported.file != "" {
						pb.instanceClass = inst
					}
					if kind := f.httpClientType(param.ChildByFieldName("type"), signature); kind != "" {
						pb.httpClient, pb.httpFollowRedir = kind, true
					}
					if defVal := param.ChildByFieldName("value"); defVal != nil &&
						signature != nil && signature.classSummary != nil && signature.classSummary.wrapper != nil {
						if lit := f.literal(defVal); lit != nil {
							pb.constant = lit
						}
					}
					env.names[ident] = pb
					paramPos++
				}
			}
			if receiverClass != nil {
				if first != nil &&
					first.Kind() != "list_splat_pattern" && first.Kind() != "dictionary_splat_pattern" {
					if ident := parameterName(first); ident != nil {
						b := f.serverBinding(f.serverClasses[receiverClass.Id()], receiverClass, env)
						b.receiver = env.parent
						b.receiverFields = make(map[string]binding)
						if f.text(n.ChildByFieldName("name")) == "__init__" {
							b.receiverBase = env.parent.initialFields
						} else {
							b.receiverBase = env.parent.fields
						}
						env.names[f.text(ident)] = b
					}
				}
			}
		}
		if h := f.lowHandlers[n.Id()]; h.param != "" {
			b := env.names[h.param]
			b.dispatch = h.server
			env.names[h.param] = b
		}
	}
	if f.remaining < 0 {
		return "resource_limit"
	}
	if c.GotoFirstChild() {
		for {
			if reason := f.walk(ctx, c, depth+1, env, state); reason != "" {
				return reason
			}
			if !c.GotoNextSibling() {
				break
			}
		}
		c.GotoParent()
	}
	if n.Kind() == "function_definition" {
		f.inspectPythonVerifyTokenFunction(n, env)
	}
	return ""
}

type branchUndo struct {
	existed bool
	prev    binding
}

// Bind imported symbols to qualified names and invalidate a binding on
// reassignment. An unrelated object with a .tool method is not an MCP server.
type scope struct {
	methods       map[string]*sitter.Node
	classSummary  *classSummary
	names         map[string]binding
	writes        map[string]bool
	fields        map[string]binding
	initialFields map[string]binding
	parent        *scope
	branchUndo    map[string]branchUndo
}

func (s *scope) bind(name string, b binding) {
	if s.branchUndo != nil {
		if _, recorded := s.branchUndo[name]; !recorded {
			prev, existed := s.names[name]
			s.branchUndo[name] = branchUndo{existed: existed, prev: prev}
		}
	}
	s.names[name] = b
}

func (f *sourceFile) walkIfStatement(ctx context.Context, c *sitter.TreeCursor, depth int, env *scope, state walkState) string {
	ifClause := c.Node()
	f.inspectPyFailOpenGuard(ifClause, env)
	if !c.GotoFirstChild() {
		return ""
	}
	outerUndo := env.branchUndo
	hasElse := false
	touched := make(map[string]bool)
	var branchMaps []map[string]binding
	lastBinding := make(map[string]binding)

	walkBranch := func(branchDepth int, narrow *classLoopNarrow) string {
		undo := make(map[string]branchUndo)
		env.branchUndo = undo
		branchState := state
		if narrow != nil && state.classLoop != nil {
			key := narrow.key
			env.bind(state.classLoop.keyVar, binding{constant: &key})
			env.bind(state.classLoop.valVar, binding{instanceClass: narrow.classRef})
			branchState.loop = false
			branchState.staticLoop = nil
			branchState.keyLoop = nil
			branchState.classLoop = nil
		}
		reason := f.walk(ctx, c, branchDepth, env, branchState)
		env.branchUndo = outerUndo
		if reason != "" {
			for name, u := range undo {
				if u.existed {
					env.names[name] = u.prev
				} else {
					delete(env.names, name)
				}
			}
			return reason
		}
		res := make(map[string]binding, len(undo))
		for name, u := range undo {
			touched[name] = true
			b := env.names[name]
			res[name] = b
			lastBinding[name] = b
			if u.existed {
				env.names[name] = u.prev
			} else {
				delete(env.names, name)
			}
		}
		branchMaps = append(branchMaps, res)
		return ""
	}

	for {
		child := c.Node()
		switch child.Kind() {
		case "block":
			var narrow *classLoopNarrow
			if consequence := ifClause.ChildByFieldName("consequence"); consequence != nil && consequence.Id() == child.Id() {
				narrow = f.narrowClassLoop(ifClause.ChildByFieldName("condition"), env, state)
			}
			if reason := walkBranch(depth+1, narrow); reason != "" {
				c.GotoParent()
				return reason
			}
		case "else_clause":
			hasElse = true
			if reason := walkBranch(depth+1, nil); reason != "" {
				c.GotoParent()
				return reason
			}
		case "elif_clause":
			if depth+1 > maxDepth {
				c.GotoParent()
				return "depth_exceeded"
			}
			narrow := f.narrowClassLoop(child.ChildByFieldName("condition"), env, state)
			if c.GotoFirstChild() {
				for {
					ec := c.Node()
					var reason string
					if ec.Kind() == "block" {
						reason = walkBranch(depth+2, narrow)
					} else {
						env.branchUndo = outerUndo
						reason = f.walk(ctx, c, depth+2, env, state)
					}
					if reason != "" {
						c.GotoParent()
						c.GotoParent()
						return reason
					}
					if !c.GotoNextSibling() {
						break
					}
				}
				c.GotoParent()
			}
		default:
			env.branchUndo = outerUndo
			if reason := f.walk(ctx, c, depth+1, env, state); reason != "" {
				c.GotoParent()
				return reason
			}
		}
		if !c.GotoNextSibling() {
			break
		}
	}
	c.GotoParent()
	env.branchUndo = outerUndo

	for _, name := range slices.Sorted(maps.Keys(touched)) {
		pre := env.names[name]
		var localIDs []uintptr
		var imports []facts.TransportSymbol
		var singleImportNode uintptr
		addBranch := func(b binding) {
			if b.middlewareClass || b.fn != nil {
				return
			}
			if b.transportImport.File != "" {
				if !slices.Contains(imports, b.transportImport) {
					if len(imports) == 0 {
						singleImportNode = b.transportNode
					}
					imports = append(imports, b.transportImport)
				}
				return
			}
			if b.transportNode != 0 && !slices.Contains(localIDs, b.transportNode) {
				localIDs = append(localIDs, b.transportNode)
			}
		}
		for _, bm := range branchMaps {
			if b, ok := bm[name]; ok {
				addBranch(b)
			} else {
				addBranch(pre)
			}
		}
		if !hasElse {
			addBranch(pre)
		}
		merged := lastBinding[name]
		if !merged.middlewareClass && merged.fn == nil {
			switch {
			case len(localIDs)+len(imports) >= 2:
				if joined := f.joinTransportBranches(localIDs, imports); joined != 0 {
					merged.transportNode = joined
					merged.transportImport = facts.TransportSymbol{}
				}
			case len(localIDs) == 1:
				merged.transportNode = localIDs[0]
				merged.transportImport = facts.TransportSymbol{}
			case len(imports) == 1:
				merged.transportNode = singleImportNode
				merged.transportImport = imports[0]
			}
		}
		if mergedKind, sawClass := mergeBranchSubclass(name, branchMaps, merged, pre, hasElse); sawClass {
			merged.subclass = mergedKind
		}
		env.bind(name, merged)
	}
	if state.classLoop != nil {
		env.bind(state.classLoop.keyVar, binding{})
		env.bind(state.classLoop.valVar, binding{})
	}
	if f.remaining < 0 {
		return "resource_limit"
	}
	return ""
}

func mergeBranchSubclass(name string, branchMaps []map[string]binding, merged, pre binding, hasElse bool) (serverKind, bool) {
	sawClass := pre.subclass != unknownServer || merged.subclass != unknownServer
	for _, bm := range branchMaps {
		if b, ok := bm[name]; ok && b.subclass != unknownServer {
			sawClass = true
		}
	}
	if !sawClass {
		return merged.subclass, false
	}
	candidate := unknownServer
	valid := true
	consider := func(b binding) {
		if b.subclass == unknownServer {
			valid = false
			return
		}
		if candidate == unknownServer {
			candidate = b.subclass
		} else if candidate != b.subclass {
			valid = false
		}
	}
	for _, bm := range branchMaps {
		if b, ok := bm[name]; ok {
			consider(b)
		} else {
			consider(pre)
		}
	}
	if !hasElse {
		consider(pre)
	}
	if !valid || candidate == unknownServer {
		return unknownServer, true
	}
	return candidate, true
}

const serverInstance = "<MCP instance>"

type binding struct {
	slot               facts.Slot
	owner              *facts.FunctionSummary
	parameter          bool
	header             string
	headerParts        bool
	requestPath        bool
	emptyEnvSecret     bool
	emptyEnvSecretNode *sitter.Node
	queryTokenKey      string
	queryTokenLoc      *model.Location
	queryParamsAlias   bool
	configuredValue    bool
	middlewareClass    bool
	transportNode      uintptr
	transportImport    facts.TransportSymbol
	moduleScoped       bool
	sessionLookup      bool
	stdioTransport     bool
	transportKind      string
	envDefaultHost     *string
	constant           *string
	configStrings      []string
	constDepth         int
	constVal           *constExpr
	promptConstVal     *constExpr
	receiver           *scope
	receiverBase       map[string]binding
	receiverFields     map[string]binding
	export             bool
	tool               *toolDescriptor
	toolList           *toolListExpr
	handlerMap         *handlerMapExpr
	loopColl           *loopCollectionExpr
	moduleList         *moduleListExpr
	staticKeys         *staticKeyDictExpr
	moduleRef          string
	dispatchLookup     *pyDispatchLookup
	imported           symbol
	qualified          string
	appsExt            bool
	fn                 *functionDef
	low                *lowServer
	dispatch           *lowServer
	callback           *sitter.Node
	subclass           serverKind
	baseClasses        []classBaseRef
	origin             serverOrigin
	objOriginProps     map[string]serverOrigin
	class              *classSummary
	instanceClass      classRef
	classID            uint64
	ctorFnID           uint64
	httpClient         string
	httpFollowRedir    bool
	toolDecorator      bool
	instanceDict       map[string]classRef
	chainReads         []chainStateRef
	chainParam         string
	chainScalar        bool
}

func (s *scope) lookup(name string) binding {
	for ; s != nil; s = s.parent {
		if b, ok := s.names[name]; ok {
			return b
		}
	}
	return binding{}
}

func (s *scope) isBound(name string) bool {
	for ; s != nil; s = s.parent {
		if _, ok := s.names[name]; ok {
			return true
		}
	}
	return false
}

func (s *scope) resolve(name string) string {
	first, rest, dotted := strings.Cut(name, ".")
	bound := s.lookup(first).qualified
	if dotted && bound != "" {
		return bound + "." + rest
	}
	return bound
}

func isConstructor(name string) bool {
	last := name[strings.LastIndex(name, ".")+1:]
	if last == "McpServer" && strings.HasPrefix(name, "zeromcp.") {
		return true
	}
	if last == "MCPServer" && strings.HasPrefix(name, "dedalus_mcp.") {
		return true
	}
	if (last == "FunctionApp" || last == "Blueprint") && strings.HasPrefix(name, "azure.functions.") {
		return true
	}
	return (last == "FastMCP" || last == "MCPServer") &&
		(strings.HasPrefix(name, "mcp.") || strings.HasPrefix(name, "fastmcp."))
}

type serverKind uint8

const (
	unknownServer serverKind = iota
	fastServer
	lowLevelServer
)

func serverConstructor(name string) serverKind {
	if isConstructor(name) {
		return fastServer
	}
	switch name {
	case "mcp.server.Server", "mcp.server.lowlevel.Server", "mcp.server.lowlevel.server.Server":
		return lowLevelServer
	}
	return unknownServer
}

func (b binding) serverKind() serverKind {
	if b.low != nil {
		return lowLevelServer
	}
	if b.qualified == serverInstance {
		return fastServer
	}
	return unknownServer
}

func (f *sourceFile) serverBinding(kind serverKind, site *sitter.Node, env *scope) binding {
	key := f.instanceKey(site.Id())
	switch kind {
	case fastServer:
		return binding{qualified: serverInstance, origin: serverOrigin{kind: originConcrete, role: fastServer, instance: key}}
	case lowLevelServer:
		low := f.lowInstances[site.Id()]
		if low == nil {
			if !f.allowExpansion(128) {
				return binding{}
			}
			low = &lowServer{key: key, branches: make(map[string]*sitter.Node), resources: new(resourceDispatch)}
			f.lowInstances[site.Id()] = low
		}
		if !low.constructorWired {
			low.constructorWired = true
			f.wireConstructorCallbacks(low, site, env)
		}
		return binding{low: low, origin: serverOrigin{kind: originConcrete, role: lowLevelServer, instance: low.key}}
	}
	return binding{}
}

func (f *sourceFile) wireConstructorCallbacks(low *lowServer, site *sitter.Node, env *scope) {
	if low == nil || env == nil || site == nil || site.Kind() != "call" {
		return
	}
	args := site.ChildByFieldName("arguments")
	if args == nil {
		return
	}
	for arg := range children(args) {
		if arg.Kind() != "keyword_argument" {
			continue
		}
		name := f.text(arg.ChildByFieldName("name"))
		switch name {
		case "on_list_tools", "on_call_tool", "on_list_resources", "on_read_resource":
		default:
			continue
		}
		if !f.allowExpansion(64 + len(name) + len(f.path)) {
			return
		}
		value := arg.ChildByFieldName("value")
		ref, ok := f.wiredHandlerRef(value, env)
		loc := *f.location(site)
		switch name {
		case "on_list_tools":
			if !ok {
				f.registrationGap(site, "dynamic_listing")
				continue
			}
			low.listWires = append(low.listWires, lowListWire{ref: ref, location: loc, method: "list_tools", before: len(f.tools)})
		case "on_list_resources":
			if !ok {
				f.registrationGap(site, "unresolved_resource")
				continue
			}
			low.resources.hasListing = true
			low.listWires = append(low.listWires, lowListWire{ref: ref, location: loc, method: "list_resources", before: len(f.tools)})
		case "on_read_resource":
			if !ok {
				f.registrationGap(site, "unresolved_resource")
				continue
			}
			low.resources.readers++
			low.readWires = append(low.readWires, lowReadWire{ref: ref, location: loc})
		case "on_call_tool":
			low.dispatchers++
			if ok {
				if ref.localFnID != 0 {
					low.callFnID = ref.localFnID
				} else {
					low.callRef = ref
				}
			}
		}
	}
}

func (f *sourceFile) namedServer(name string, env *scope) serverKind {
	if b := env.lookup(name); b.subclass != unknownServer {
		return b.subclass
	}
	return serverConstructor(env.resolve(name))
}

func isAppsClass(name string) bool {
	switch name {
	case "mcp.server.apps.Apps", "fastmcp.apps.Apps":
		return true
	}
	return false
}

func (f *sourceFile) appsType(n *sitter.Node, env *scope) bool {
	return f.appsTypeDepth(n, env, 0)
}

func (f *sourceFile) appsTypeDepth(n *sitter.Node, env *scope, depth int) bool {
	if n == nil || depth > maxDepth || n.EndByte()-n.StartByte() > 1024 {
		return false
	}
	switch n.Kind() {
	case "type", "parenthesized_expression":
		return f.appsTypeDepth(onlyChild(n), env, depth+1)
	case "identifier", "attribute":
		return isAppsClass(env.resolve(f.text(n)))
	case "string":
		if name := f.literal(n); name != nil {
			return isAppsClass(env.resolve(*name))
		}
	case "generic_type", "subscript":
		var head *sitter.Node
		var items iter.Seq[*sitter.Node]
		if n.Kind() == "generic_type" {
			head = n.NamedChild(0)
			items = children(n.NamedChild(1))
		} else {
			head = n.ChildByFieldName("value")
			items = children(n)
		}
		if head == nil {
			return false
		}
		switch env.resolve(f.text(head)) {
		case "typing.Annotated", "typing_extensions.Annotated", "typing.Optional", "typing_extensions.Optional":
			for item := range items {
				if item.StartByte() == head.StartByte() {
					continue
				}
				return f.appsTypeDepth(item, env, depth+1)
			}
		case "typing.Union", "typing_extensions.Union":
			var args []*sitter.Node
			for item := range items {
				if item.StartByte() == head.StartByte() {
					continue
				}
				args = append(args, item)
			}
			if len(args) == 2 {
				if isNoneType(args[0]) {
					return f.appsTypeDepth(args[1], env, depth+1)
				}
				if isNoneType(args[1]) {
					return f.appsTypeDepth(args[0], env, depth+1)
				}
			}
		}
	case "binary_operator":
		if op := n.ChildByFieldName("operator"); op == nil || f.text(op) != "|" {
			return false
		}
		left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
		if isNoneType(left) {
			return f.appsTypeDepth(right, env, depth+1)
		}
		if isNoneType(right) {
			return f.appsTypeDepth(left, env, depth+1)
		}
	}
	return false
}

func (f *sourceFile) serverType(n *sitter.Node, env *scope) serverKind {
	return f.serverTypeDepth(n, env, 0)
}

func (f *sourceFile) serverTypeDepth(n *sitter.Node, env *scope, depth int) serverKind {
	if n == nil || depth > maxDepth || n.EndByte()-n.StartByte() > 1024 {
		return unknownServer
	}
	switch n.Kind() {
	case "type", "parenthesized_expression":
		return f.serverTypeDepth(onlyChild(n), env, depth+1)
	case "identifier", "attribute":
		return f.namedServer(f.text(n), env)
	case "string":
		if name := f.literal(n); name != nil {
			return f.namedServer(*name, env)
		}
	case "generic_type", "subscript":
		var head *sitter.Node
		var items iter.Seq[*sitter.Node]
		if n.Kind() == "generic_type" {
			head = n.NamedChild(0)
			items = children(n.NamedChild(1))
		} else {
			head = n.ChildByFieldName("value")
			items = children(n)
		}
		if head == nil {
			return unknownServer
		}
		switch env.resolve(f.text(head)) {
		case "typing.Annotated", "typing_extensions.Annotated", "typing.Optional", "typing_extensions.Optional":
			for item := range items {
				if item.StartByte() == head.StartByte() {
					continue
				}
				return f.serverTypeDepth(item, env, depth+1)
			}
		case "typing.Union", "typing_extensions.Union":
			var args []*sitter.Node
			for item := range items {
				if item.StartByte() == head.StartByte() {
					continue
				}
				args = append(args, item)
			}
			if len(args) == 2 {
				if isNoneType(args[0]) {
					return f.serverTypeDepth(args[1], env, depth+1)
				}
				if isNoneType(args[1]) {
					return f.serverTypeDepth(args[0], env, depth+1)
				}
			}
		}
		// Generic-subscripted server classes and generic bases: unwrap to the
		// subscripted head (for example FastMCP[LifespanResultT] -> FastMCP).
		if kind := f.serverTypeDepth(head, env, depth+1); kind != unknownServer {
			return kind
		}
	case "binary_operator":
		if op := n.ChildByFieldName("operator"); op == nil || f.text(op) != "|" {
			return unknownServer
		}
		left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
		if isNoneType(left) {
			return f.serverTypeDepth(right, env, depth+1)
		}
		if isNoneType(right) {
			return f.serverTypeDepth(left, env, depth+1)
		}
	}
	return unknownServer
}

func (f *sourceFile) serverSubclass(n *sitter.Node, env *scope) serverKind {
	for base := range children(n.ChildByFieldName("superclasses")) {
		if kind := f.serverType(base, env); kind != unknownServer {
			return kind
		}
	}
	return unknownServer
}

func (f *sourceFile) classBaseClasses(n *sitter.Node, env *scope) []classBaseRef {
	var refs []classBaseRef
	for base := range children(n.ChildByFieldName("superclasses")) {
		if len(refs) >= 8 || !f.allowExpansion(32) {
			break
		}
		if ref, ok := f.classBaseRef(base, env, 0); ok {
			refs = append(refs, ref)
		}
	}
	return refs
}

func (f *sourceFile) classBaseRef(n *sitter.Node, env *scope, depth int) (classBaseRef, bool) {
	if n == nil || depth > maxDepth || n.EndByte()-n.StartByte() > 1024 {
		return classBaseRef{}, false
	}
	for n != nil && (n.Kind() == "parenthesized_expression" || n.Kind() == "type") {
		n = onlyChild(n)
		depth++
		if depth > maxDepth {
			return classBaseRef{}, false
		}
	}
	if n == nil {
		return classBaseRef{}, false
	}
	if kind := f.serverTypeDepth(n, env, depth); kind != unknownServer {
		return classBaseRef{kind: kind}, true
	}
	switch n.Kind() {
	case "subscript", "generic_type":
		var head *sitter.Node
		if n.Kind() == "generic_type" {
			head = n.NamedChild(0)
		} else {
			head = n.ChildByFieldName("value")
		}
		if head != nil {
			return f.classBaseRef(head, env, depth+1)
		}
	case "identifier":
		name := f.text(n)
		b := env.lookup(name)
		if b.imported.file != "" {
			return classBaseRef{ref: b.imported}, true
		}
		if b.class != nil && b.export {
			return classBaseRef{ref: symbol{file: f.path, name: b.class.name}}, true
		}
		if b.qualified == "" && b.fn == nil && b.low == nil && b.origin.kind == originNone &&
			b.imported.file == "" && b.class == nil && !b.parameter {
			return classBaseRef{ref: symbol{file: f.path, name: name}}, true
		}
	case "attribute":
		if sym := f.moduleAttrSymbol(n.ChildByFieldName("object"), f.text(n.ChildByFieldName("attribute")), env); sym.file != "" {
			return classBaseRef{ref: sym}, true
		}
	case "string":
		if name := f.literal(n); name != nil {
			b := env.lookup(*name)
			if b.imported.file != "" {
				return classBaseRef{ref: b.imported}, true
			}
			if b.class != nil && b.export {
				return classBaseRef{ref: symbol{file: f.path, name: b.class.name}}, true
			}
		}
	}
	return classBaseRef{}, false
}

func (f *sourceFile) typeVarServerKind(n *sitter.Node, env *scope, depth int) serverKind {
	if n == nil || depth > maxDepth || n.EndByte()-n.StartByte() > 1024 {
		return unknownServer
	}
	switch n.Kind() {
	case "type", "parenthesized_expression":
		return f.typeVarServerKind(onlyChild(n), env, depth+1)
	case "generic_type", "subscript":
		var head *sitter.Node
		var items iter.Seq[*sitter.Node]
		if n.Kind() == "generic_type" {
			head = n.NamedChild(0)
			items = children(n.NamedChild(1))
		} else {
			head = n.ChildByFieldName("value")
			items = children(n)
		}
		if head == nil {
			return unknownServer
		}
		if !f.isTypeAnnotationBase(head, env) {
			return unknownServer
		}
		for item := range items {
			if item.StartByte() == head.StartByte() {
				continue
			}
			return f.serverTypeDepth(item, env, depth+1)
		}
	}
	return unknownServer
}

func (f *sourceFile) isTypeAnnotationBase(head *sitter.Node, env *scope) bool {
	if head == nil {
		return false
	}
	if head.Kind() == "identifier" {
		txt := f.text(head)
		if txt == "type" && (!env.isBound("type") || env.resolve("type") == "builtins.type") {
			return true
		}
	}
	switch env.resolve(f.text(head)) {
	case "builtins.type", "typing.Type", "typing_extensions.Type":
		return true
	}
	return false
}

func (f *sourceFile) serverTypeSymbol(n *sitter.Node, env *scope, depth int) symbol {
	if n == nil || depth > maxDepth || n.EndByte()-n.StartByte() > 1024 {
		return symbol{}
	}
	switch n.Kind() {
	case "type", "parenthesized_expression":
		return f.serverTypeSymbol(onlyChild(n), env, depth+1)
	case "identifier":
		name := f.text(n)
		if f.isVarMutated(name, env) {
			return symbol{}
		}
		b := env.lookup(name)
		if b.imported.file != "" {
			if f.allowExpansion(32 + len(b.imported.name)) {
				return b.imported
			}
		}
		if b.class != nil && b.export {
			return symbol{file: f.path, name: b.class.name}
		}
	case "attribute":
		if sym := f.moduleAttrSymbol(n.ChildByFieldName("object"), f.text(n.ChildByFieldName("attribute")), env); sym.file != "" {
			return sym
		}
	case "string":
		if name := f.literal(n); name != nil {
			b := env.lookup(*name)
			if b.imported.file != "" {
				return b.imported
			}
			if b.class != nil && b.export {
				return symbol{file: f.path, name: b.class.name}
			}
		}
	case "generic_type", "subscript":
		var head *sitter.Node
		var items iter.Seq[*sitter.Node]
		if n.Kind() == "generic_type" {
			head = n.NamedChild(0)
			items = children(n.NamedChild(1))
		} else {
			head = n.ChildByFieldName("value")
			items = children(n)
		}
		if head == nil {
			return symbol{}
		}
		switch env.resolve(f.text(head)) {
		case "typing.Annotated", "typing_extensions.Annotated", "typing.Optional", "typing_extensions.Optional":
			for item := range items {
				if item.StartByte() == head.StartByte() {
					continue
				}
				return f.serverTypeSymbol(item, env, depth+1)
			}
		case "typing.Union", "typing_extensions.Union":
			var args []*sitter.Node
			for item := range items {
				if item.StartByte() == head.StartByte() {
					continue
				}
				args = append(args, item)
			}
			if len(args) == 2 {
				if isNoneType(args[0]) {
					return f.serverTypeSymbol(args[1], env, depth+1)
				}
				if isNoneType(args[1]) {
					return f.serverTypeSymbol(args[0], env, depth+1)
				}
			}
		}
		return f.serverTypeSymbol(head, env, depth+1)
	case "binary_operator":
		if op := n.ChildByFieldName("operator"); op != nil && f.text(op) == "|" {
			left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
			if isNoneType(left) {
				return f.serverTypeSymbol(right, env, depth+1)
			}
			if isNoneType(right) {
				return f.serverTypeSymbol(left, env, depth+1)
			}
		}
	}
	return symbol{}
}

func (f *sourceFile) serverValue(n *sitter.Node, env *scope) binding {
	for depth := 0; n != nil && n.Kind() == "parenthesized_expression" && depth < maxDepth; depth++ {
		n = onlyChild(n)
	}
	if n == nil {
		return binding{}
	}
	switch n.Kind() {
	case "identifier":
		b := env.lookup(f.text(n))
		return binding{qualified: b.serverName(), appsExt: b.appsExt, low: b.low, transportNode: b.transportNode, origin: b.origin, objOriginProps: b.objOriginProps}
	case "attribute":
		b := f.serverField(n, env)
		if b.qualified != "" || b.appsExt || b.low != nil || b.origin.kind != originNone {
			return binding{qualified: b.serverName(), appsExt: b.appsExt, low: b.low, transportNode: b.transportNode, origin: b.origin, objOriginProps: b.objOriginProps}
		}
		obj := n.ChildByFieldName("object")
		attr := f.text(n.ChildByFieldName("attribute"))
		if obj != nil && obj.Kind() == "identifier" {
			ob := env.lookup(f.text(obj))
			if ob.origin.kind == originParam {
				return binding{origin: serverOrigin{kind: originParamProp, fnID: ob.origin.fnID, paramIdx: ob.origin.paramIdx, prop: attr}}
			}
			if propOrig, ok := ob.objOriginProps[attr]; ok {
				return binding{origin: propOrig}
			}
		}
		if sym := f.moduleAttrSymbol(obj, attr, env); sym.file != "" {
			return binding{origin: serverOrigin{kind: originImport, ref: sym}}
		}
	case "subscript":
		obj := n.ChildByFieldName("value")
		if obj != nil && obj.Kind() == "identifier" {
			if key := f.metadataLiteral(n.ChildByFieldName("subscript"), env); key != nil {
				ob := env.lookup(f.text(obj))
				if ob.origin.kind == originParam {
					return binding{origin: serverOrigin{kind: originParamProp, fnID: ob.origin.fnID, paramIdx: ob.origin.paramIdx, prop: *key}}
				}
				if propOrig, ok := ob.objOriginProps[*key]; ok {
					return binding{origin: propOrig}
				}
			}
		}
	case "dictionary":
		keys, complete := f.literalKeys(n)
		if complete && len(keys) > 0 {
			var props map[string]serverOrigin
			for _, k := range slices.Sorted(maps.Keys(keys)) {
				vb := f.serverValue(keys[k], env)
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
		}
	case "call":
		fn := n.ChildByFieldName("function")
		if fn == nil || fn.EndByte()-fn.StartByte() > 1024 {
			break
		}
		if isAppsClass(env.resolve(f.text(fn))) {
			return binding{appsExt: true}
		}
		if fn.Kind() == "attribute" && f.text(fn.ChildByFieldName("attribute")) == "get" {
			obj := fn.ChildByFieldName("object")
			args := n.ChildByFieldName("arguments")
			if obj != nil && obj.Kind() == "identifier" {
				var posArgs []*sitter.Node
				hasOther := false
				for arg := range children(args) {
					if arg.Kind() == "keyword_argument" || arg.Kind() == "dictionary_splat" || arg.Kind() == "list_splat" {
						hasOther = true
						break
					}
					posArgs = append(posArgs, arg)
				}
				if !hasOther && len(posArgs) == 1 {
					if key := f.metadataLiteral(posArgs[0], env); key != nil {
						ob := env.lookup(f.text(obj))
						if ob.origin.kind == originParam {
							return binding{origin: serverOrigin{kind: originParamProp, fnID: ob.origin.fnID, paramIdx: ob.origin.paramIdx, prop: *key}}
						}
						if propOrig, ok := ob.objOriginProps[*key]; ok {
							return binding{origin: propOrig}
						}
					}
				}
			}
		}
		if env.resolve(f.text(fn)) == "types.SimpleNamespace" {
			var props map[string]serverOrigin
			for arg := range children(n.ChildByFieldName("arguments")) {
				if arg.Kind() != "keyword_argument" {
					continue
				}
				k := f.text(arg.ChildByFieldName("name"))
				vb := f.serverValue(arg.ChildByFieldName("value"), env)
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
		}
		if fn.Kind() == "identifier" {
			if fb := env.lookup(f.text(fn)); fb.class != nil && fb.class.wrapper != nil {
				return binding{
					origin: serverOrigin{
						kind:     originConcrete,
						role:     fastServer,
						instance: f.instanceKey(n.Id()),
						wrapper:  fb.class.wrapper,
					},
					transportNode: n.Id(),
				}
			}
		}
		name := f.text(fn)
		kind := f.namedServer(name, env)
		if def := env.lookup(name).fn; kind == unknownServer && def != nil {
			kind = def.returnKind()
		}
		if kind != unknownServer {
			b := f.serverBinding(kind, n, env)
			b.transportNode = n.Id()
			return b
		}
		if fn.Kind() == "identifier" {
			fb := env.lookup(f.text(fn))
			if fb.fn != nil {
				return binding{origin: serverOrigin{kind: originFactoryCall, localFnID: fb.fn.id, instance: f.instanceKey(n.Id())}, transportNode: n.Id()}
			}
			if fb.imported.file != "" {
				return binding{origin: serverOrigin{kind: originFactoryCall, ref: fb.imported, instance: f.instanceKey(n.Id())}, transportNode: n.Id()}
			}
			if fb.class != nil && fb.export {
				return binding{origin: serverOrigin{kind: originFactoryCall, ref: symbol{file: f.path, name: fb.class.name}, instance: f.instanceKey(n.Id())}, transportNode: n.Id()}
			}
		} else if fn.Kind() == "attribute" {
			if sym := f.moduleAttrSymbol(fn.ChildByFieldName("object"), f.text(fn.ChildByFieldName("attribute")), env); sym.file != "" {
				return binding{origin: serverOrigin{kind: originFactoryCall, ref: sym, instance: f.instanceKey(n.Id())}, transportNode: n.Id()}
			}
		}
	}
	return binding{}
}

func (b binding) serverName() string {
	if b.qualified == serverInstance {
		return serverInstance
	}
	return ""
}

func (f *sourceFile) methodClass(fn *sitter.Node) *sitter.Node {
	parent := fn.Parent()
	if parent != nil && parent.Kind() == "decorated_definition" {
		for child := range children(parent) {
			if child.Kind() != "decorator" {
				continue
			}
			expr := firstChild(child)
			if expr != nil {
				switch f.text(expr) {
				case "staticmethod", "classmethod", "builtins.staticmethod", "builtins.classmethod":
					return nil
				}
			}
		}
		parent = parent.Parent()
	}
	if parent == nil || parent.Kind() != "block" {
		return nil
	}
	classDef := parent.Parent()
	if classDef != nil && classDef.Kind() == "class_definition" {
		return classDef
	}
	return nil
}

func (f *sourceFile) classMethodClass(fn *sitter.Node) *sitter.Node {
	if fn == nil {
		return nil
	}
	parent := fn.Parent()
	if parent == nil || parent.Kind() != "decorated_definition" {
		return nil
	}
	hasClassMethod := false
	for child := range children(parent) {
		if child.Kind() != "decorator" {
			continue
		}
		expr := firstChild(child)
		if expr != nil && (f.text(expr) == "classmethod" || f.text(expr) == "builtins.classmethod") {
			hasClassMethod = true
		}
	}
	if !hasClassMethod {
		return nil
	}
	block := parent.Parent()
	if block == nil || block.Kind() != "block" {
		return nil
	}
	classDef := block.Parent()
	if classDef != nil && classDef.Kind() == "class_definition" {
		return classDef
	}
	return nil
}

// importedModuleFile maps a from-import target that names an intra-repo
// submodule (for example `from tools import app`) to its snapshot file.
func (f *sourceFile) importedModuleFile(prefix, name string) string {
	if prefix == "" || name == "" {
		return ""
	}
	var candidate string
	if strings.HasSuffix(prefix, ".") {
		candidate = prefix + name
	} else {
		candidate = prefix + "." + name
	}
	resolved := f.moduleName(candidate, false)
	if resolved == "" {
		return ""
	}
	return f.modules[resolved]
}

func (f *sourceFile) bindImport(n *sitter.Node, env *scope) bool {
	module := n.ChildByFieldName("module_name")
	prefix := f.text(module)
	for child := range children(n) {
		if module != nil && child.StartByte() == module.StartByte() {
			continue
		}
		var name, alias string
		switch child.Kind() {
		case "aliased_import":
			name = f.text(child.ChildByFieldName("name"))
			alias = f.text(child.ChildByFieldName("alias"))
		case "dotted_name":
			name = f.text(child)
			alias, _, _ = strings.Cut(name, ".")
			if module == nil {
				name = alias
			}
		default:
			continue
		}
		b := binding{}
		if module != nil {
			if !f.allowExpansion(len(prefix)) {
				return false
			}
			b.imported = f.symbol(prefix, name)
			if resolved := f.importedModuleFile(prefix, name); resolved != "" {
				b.moduleRef = resolved
			}
			if b.imported.file != "" {
				b.origin = serverOrigin{kind: originImport, ref: b.imported}
				b.transportImport = facts.TransportSymbol{File: b.imported.file, Name: b.imported.name}
				b.transportNode = child.Id()
				f.transports.InheritImport(child.Id(), b.transportImport)
			}
			b.export = env.parent == nil && moduleStatement(n)
			if strings.HasSuffix(prefix, ".") {
				name = prefix + name
			} else {
				name = prefix + "." + name
			}
		} else if resolved := f.moduleName(name, false); resolved != "" {
			// `import pkg.module as alias` refers to the module file itself.
			b.moduleRef = f.modules[resolved]
		}
		if name == "mcp.server.auth" || strings.HasPrefix(name, "mcp.server.auth.") {
			f.oauthScope = true
		}
		b.qualified = name
		b.moduleScoped = env.parent == nil
		env.bind(alias, b)
	}
	return true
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
				if child != nil && child.Kind() != "comment" && !yield(child) {
					return
				}
			}
			return
		}
		c := n.Walk()
		defer c.Close()
		for ok := c.GotoFirstChild(); ok; ok = c.GotoNextSibling() {
			child := c.Node()
			if child.IsNamed() && child.Kind() != "comment" && !yield(child) {
				return
			}
		}
	}
}

func firstChild(n *sitter.Node) *sitter.Node {
	if n == nil {
		return nil
	}
	count := n.NamedChildCount()
	for i := uint(0); i < count; i++ {
		if child := n.NamedChild(i); child != nil && child.Kind() != "comment" {
			return child
		}
	}
	return nil
}

func nthChild(n *sitter.Node, index int) *sitter.Node {
	i := 0
	for child := range children(n) {
		if i == index {
			return child
		}
		i++
	}
	return nil
}

func onlyChild(n *sitter.Node) *sitter.Node {
	var only *sitter.Node
	for child := range children(n) {
		if only != nil {
			return nil
		}
		only = child
	}
	return only
}

func (f *sourceFile) text(n *sitter.Node) string {
	if n == nil {
		return ""
	}
	return n.Utf8Text(f.data)
}

func (f *sourceFile) keyword(args *sitter.Node, name string) *sitter.Node {
	for arg := range children(args) {
		if arg.Kind() == "keyword_argument" && f.text(arg.ChildByFieldName("name")) == name {
			return arg.ChildByFieldName("value")
		}
	}
	return nil
}

func docstring(fn *sitter.Node) *sitter.Node {
	statement := firstChild(fn.ChildByFieldName("body"))
	if statement == nil || statement.Kind() != "expression_statement" {
		return nil
	}
	expr := firstChild(statement)
	inner := expr
	for depth := 0; inner != nil && inner.Kind() == "parenthesized_expression"; depth++ {
		if depth >= maxDepth {
			return nil
		}
		inner = firstChild(inner)
	}
	if inner == nil {
		return nil
	}
	switch inner.Kind() {
	case "string", "concatenated_string":
		return expr
	default:
		return nil
	}
}

func (f *sourceFile) description(tool *registration, field string, expr *sitter.Node, env *scope) (*string, bool) {
	if expr == nil {
		return nil, true // Known absence, distinct from an unevaluable expression.
	}
	s := f.metadataLiteral(expr, env)
	if s == nil {
		if ce := f.buildConstExpr(expr, env); ce != nil && (field == "title" || field == "annotation:title") {
			if field == "title" {
				tool.pendingTitle = ce
			} else {
				tool.pendingAnnTitle = ce
			}
			return nil, false
		}
		tool.gaps = append(tool.gaps, field)
	}
	return s, s != nil
}

func parameterName(n *sitter.Node) *sitter.Node {
	if name := n.ChildByFieldName("name"); name != nil {
		return name
	}
	if n.Kind() == "typed_parameter" {
		n = firstChild(n)
	}
	if n.Kind() == "list_splat_pattern" || n.Kind() == "dictionary_splat_pattern" {
		n = firstChild(n)
	}
	if n.Kind() == "identifier" {
		return n
	}
	return nil // Positional-only and keyword-only separators have no name.
}

func (f *sourceFile) parameter(name string, n *sitter.Node, env *scope) model.Parameter {
	typ := n.ChildByFieldName("type")
	param := model.Parameter{Name: name, DeclaredType: f.text(typ), DescriptionResolved: true}
	generic := firstChild(typ)
	if generic == nil {
		return param
	}
	var items iter.Seq[*sitter.Node]
	var head *sitter.Node
	switch generic.Kind() {
	case "generic_type":
		head = generic.NamedChild(0)
		items = children(generic.NamedChild(1))
	case "subscript":
		head = generic.ChildByFieldName("value")
		items = children(generic)
	default:
		return param
	}
	symbol := env.resolve(f.text(head))
	if symbol != "typing.Annotated" && symbol != "typing_extensions.Annotated" {
		return param
	}
	first := true
	sawUnresolved := false
	for item := range items {
		if item.StartByte() == head.StartByte() {
			continue
		}
		if first {
			param.DeclaredType = f.text(item)
			first = false
			continue
		}
		expr := item
		if expr.Kind() == "type" {
			expr = firstChild(expr)
		}
		if expr == nil {
			continue
		}
		if expr.Kind() == "call" {
			if env.resolve(f.text(expr.ChildByFieldName("function"))) != "pydantic.Field" {
				continue
			}
			fargs := expr.ChildByFieldName("arguments")
			desc := f.keyword(fargs, "description")
			if desc == nil {
				if keywordSplat(fargs) != nil {
					sawUnresolved = true
				}
				continue
			}
			if desc.Kind() == "none" {
				continue
			}
			if s := f.literal(desc); s != nil {
				param.Description = s
				param.DescriptionResolved = true
				return param
			}
			sawUnresolved = true
			continue
		}
		if s := f.literal(expr); s != nil {
			param.Description = s
			param.DescriptionResolved = true
			return param
		}
		switch expr.Kind() {
		case "string", "concatenated_string", "parenthesized_expression", "binary_operator", "identifier", "attribute", "subscript":
			sawUnresolved = true
		}
	}
	if sawUnresolved {
		param.DescriptionResolved = false
	}
	return param
}

func (f *sourceFile) isContextParam(n *sitter.Node, env *scope) bool {
	return f.isContextType(n.ChildByFieldName("type"), env, 0)
}

func isNoneType(n *sitter.Node) bool {
	for depth := 0; n != nil && (n.Kind() == "type" || n.Kind() == "parenthesized_expression"); depth++ {
		if depth >= maxDepth {
			return false
		}
		n = firstChild(n)
	}
	return n != nil && n.Kind() == "none"
}

func (f *sourceFile) isContextType(n *sitter.Node, env *scope, depth int) bool {
	if n == nil || depth > maxDepth {
		return false
	}
	switch n.Kind() {
	case "type", "parenthesized_expression":
		return f.isContextType(firstChild(n), env, depth+1)
	case "identifier", "attribute":
		sym := env.resolve(f.text(n))
		return strings.HasSuffix(sym, ".Context") && (strings.HasPrefix(sym, "mcp.") || strings.HasPrefix(sym, "fastmcp."))
	case "generic_type", "subscript":
		var head *sitter.Node
		var items iter.Seq[*sitter.Node]
		if n.Kind() == "generic_type" {
			head = n.NamedChild(0)
			items = children(n.NamedChild(1))
		} else {
			head = n.ChildByFieldName("value")
			items = children(n)
		}
		sym := env.resolve(f.text(head))
		if strings.HasSuffix(sym, ".Context") && (strings.HasPrefix(sym, "mcp.") || strings.HasPrefix(sym, "fastmcp.")) {
			return true
		}
		switch sym {
		case "typing.Annotated", "typing_extensions.Annotated", "typing.Optional", "typing_extensions.Optional":
			for item := range items {
				if head != nil && item.StartByte() == head.StartByte() {
					continue
				}
				return f.isContextType(item, env, depth+1)
			}
		case "typing.Union", "typing_extensions.Union":
			var args []*sitter.Node
			for item := range items {
				if head != nil && item.StartByte() == head.StartByte() {
					continue
				}
				args = append(args, item)
			}
			return len(args) == 2 && ((isNoneType(args[0]) && f.isContextType(args[1], env, depth+1)) ||
				(isNoneType(args[1]) && f.isContextType(args[0], env, depth+1)))
		}
	case "binary_operator":
		if op := n.ChildByFieldName("operator"); op == nil || f.text(op) != "|" {
			return false
		}
		left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
		return (isNoneType(left) && f.isContextType(right, env, depth+1)) ||
			(isNoneType(right) && f.isContextType(left, env, depth+1))
	}
	return false
}

// literal accepts one Unicode string. Dynamic expressions and unsupported
// escapes stay unresolved so downstream rules only see known text.
func (f *sourceFile) literal(n *sitter.Node) *string {
	for depth := 0; n != nil && n.Kind() == "parenthesized_expression"; depth++ {
		if depth >= maxDepth {
			return nil
		}
		n = firstChild(n)
	}
	if n == nil || n.Kind() != "string" {
		return nil
	}
	start := n.NamedChild(0)
	end := n.NamedChild(n.NamedChildCount() - 1)
	prefix := strings.TrimRight(strings.ToLower(f.text(start)), "'\"")
	if prefix != "" && prefix != "u" && prefix != "r" {
		return nil
	}
	body := strings.ReplaceAll(string(f.data[start.EndByte():end.StartByte()]), "\r\n", "\n")
	body = strings.ReplaceAll(body, "\r", "\n")
	if prefix == "r" {
		return &body
	}
	return decodeEscapes(body)
}

func decodeEscapes(s string) *string {
	var out strings.Builder
	for {
		before, rest, found := strings.Cut(s, "\\")
		out.WriteString(before)
		if !found {
			break
		}
		if rest == "" {
			return nil
		}
		ch := rest[0]
		s = rest[1:]
		switch ch {
		case '\n':
		case '\\', '\'', '"':
			out.WriteByte(ch)
		case 'a', 'b', 'f', 'n', 'r', 't', 'v':
			out.WriteByte("\a\b\f\n\r\t\v"[strings.IndexByte("abfnrtv", ch)])
		case 'x', 'u', 'U':
			width := map[byte]int{'x': 2, 'u': 4, 'U': 8}[ch]
			if len(s) < width {
				return nil
			}
			value, err := strconv.ParseUint(s[:width], 16, 32)
			if err != nil || value > utf8.MaxRune || !utf8.ValidRune(rune(value)) {
				return nil
			}
			out.WriteRune(rune(value))
			s = s[width:]
		case 'N':
			return nil // Unicode character names require a separate database.
		case '0', '1', '2', '3', '4', '5', '6', '7':
			length := 1
			for length < min(3, len(rest)) && rest[length] >= '0' && rest[length] <= '7' {
				length++
			}
			value, _ := strconv.ParseUint(rest[:length], 8, 16)
			out.WriteRune(rune(value))
			s = rest[length:]
		default:
			out.WriteByte('\\') // Python preserves unrecognized escapes.
			out.WriteByte(ch)
		}
	}
	value := out.String()
	return &value
}
