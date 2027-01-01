package opengrep

import (
	"bytes"
	"crypto/sha256"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
)

// scopeFlags summarizes rare sanitizer/exemption trigger tokens across a set of files.
// Each flag is an over-approximation: a false positive merely retains a sanitizer clause,
// while a false negative is impossible because the corresponding Opengrep pattern literally
// requires the checked token substring.
type scopeFlags struct {
	hasRealpath             bool
	hasFileType             bool
	hasIPGuard              bool
	hasBaseURL              bool // JS/TS baseURL or Python base_url
	hasURLParse             bool // Python urlparse / urlsplit
	hasNewURL               bool // JS/TS new URL( / URL(
	hasHostname             bool // JS/TS .hostname / .host / .origin
	hasBasename             bool
	hasDigest               bool
	hasTempDirFallback      bool
	hasPyIsRelativeTo       bool
	hasPyCommonpath         bool
	hasPyRelativeTo         bool
	hasPyParents            bool
	hasPyStartsWith         bool
	hasPyResolve            bool
	hasPyCanonicalPathGuard bool // per-file conjunction: (.resolve(|realpath) && (is_relative_to|commonpath|relative_to|.parents|startswith)
	hasPyReSub              bool
	hasPyShlex              bool
	hasPyURLQuote           bool
	hasPyLitReassign        bool
	hasTSPathResolve        bool
	hasSplit                bool
	hasSetOrMap             bool
	hasSQLSelect            bool
	hasDotIncludes          bool
	hasDotHas               bool
	hasJSInOp               bool
	hasDotGet               bool
	hasDotReplace           bool
	hasRequire              bool
	hasFSExtra              bool
	hasDeno                 bool
	hasBun                  bool
	hasVSCodeFS             bool
	hasSuperagent           bool
	hasPycurl               bool
	hasUrllib3              bool
	hasHTTPClientMod        bool
	hasPlaywright           bool
	hasPuppeteer            bool
	hasSelenium             bool
	hasAiohttp              bool
	hasCurlCffi             bool
}

func (a *scopeFlags) merge(b scopeFlags) {
	a.hasRealpath = a.hasRealpath || b.hasRealpath
	a.hasFileType = a.hasFileType || b.hasFileType
	a.hasIPGuard = a.hasIPGuard || b.hasIPGuard
	a.hasBaseURL = a.hasBaseURL || b.hasBaseURL
	a.hasURLParse = a.hasURLParse || b.hasURLParse
	a.hasNewURL = a.hasNewURL || b.hasNewURL
	a.hasHostname = a.hasHostname || b.hasHostname
	a.hasBasename = a.hasBasename || b.hasBasename
	a.hasDigest = a.hasDigest || b.hasDigest
	a.hasTempDirFallback = a.hasTempDirFallback || b.hasTempDirFallback
	a.hasPyIsRelativeTo = a.hasPyIsRelativeTo || b.hasPyIsRelativeTo
	a.hasPyCommonpath = a.hasPyCommonpath || b.hasPyCommonpath
	a.hasPyRelativeTo = a.hasPyRelativeTo || b.hasPyRelativeTo
	a.hasPyParents = a.hasPyParents || b.hasPyParents
	a.hasPyStartsWith = a.hasPyStartsWith || b.hasPyStartsWith
	a.hasPyResolve = a.hasPyResolve || b.hasPyResolve
	a.hasPyCanonicalPathGuard = a.hasPyCanonicalPathGuard || b.hasPyCanonicalPathGuard
	a.hasPyReSub = a.hasPyReSub || b.hasPyReSub
	a.hasPyShlex = a.hasPyShlex || b.hasPyShlex
	a.hasPyURLQuote = a.hasPyURLQuote || b.hasPyURLQuote
	a.hasPyLitReassign = a.hasPyLitReassign || b.hasPyLitReassign
	a.hasTSPathResolve = a.hasTSPathResolve || b.hasTSPathResolve
	a.hasSplit = a.hasSplit || b.hasSplit
	a.hasSetOrMap = a.hasSetOrMap || b.hasSetOrMap
	a.hasSQLSelect = a.hasSQLSelect || b.hasSQLSelect
	a.hasDotIncludes = a.hasDotIncludes || b.hasDotIncludes
	a.hasDotHas = a.hasDotHas || b.hasDotHas
	a.hasJSInOp = a.hasJSInOp || b.hasJSInOp
	a.hasDotGet = a.hasDotGet || b.hasDotGet
	a.hasDotReplace = a.hasDotReplace || b.hasDotReplace
	a.hasRequire = a.hasRequire || b.hasRequire
	a.hasFSExtra = a.hasFSExtra || b.hasFSExtra
	a.hasDeno = a.hasDeno || b.hasDeno
	a.hasBun = a.hasBun || b.hasBun
	a.hasVSCodeFS = a.hasVSCodeFS || b.hasVSCodeFS
	a.hasSuperagent = a.hasSuperagent || b.hasSuperagent
	a.hasPycurl = a.hasPycurl || b.hasPycurl
	a.hasUrllib3 = a.hasUrllib3 || b.hasUrllib3
	a.hasHTTPClientMod = a.hasHTTPClientMod || b.hasHTTPClientMod
	a.hasPlaywright = a.hasPlaywright || b.hasPlaywright
	a.hasPuppeteer = a.hasPuppeteer || b.hasPuppeteer
	a.hasSelenium = a.hasSelenium || b.hasSelenium
	a.hasAiohttp = a.hasAiohttp || b.hasAiohttp
	a.hasCurlCffi = a.hasCurlCffi || b.hasCurlCffi
}

func scanScopeFlags(src []byte, isPython bool) scopeFlags {
	fl := scopeFlags{
		hasRealpath: bytes.Contains(src, []byte("realpath")),
		hasFileType: bytes.Contains(src, []byte("file-type")),
		hasIPGuard: containsAny(src,
			"BlockList", "ipaddr", "ipaddress", "isPrivate", "is_private", "is_global",
			"getaddrinfo", "dns.lookup", "lookup(", "resolve4", "resolve6", "isIP",
			"ip_address", "ip_network", "checkIp", "isBlocked", "privateIp", "ssrf",
		) || containsWord(src, "dns"),
		hasBaseURL:    containsAny(src, "baseURL", "base_url"),
		hasURLParse:   containsAny(src, "urlparse", "urlsplit"),
		hasBasename:   bytes.Contains(src, []byte("basename")),
		hasDigest:     bytes.Contains(src, []byte("digest")),
		hasSplit:      bytes.Contains(src, []byte(".split")),
		hasSetOrMap:   containsAny(src, "new Set", "new Map"),
		hasSQLSelect:  containsWordASCIIFold(src, "select"),
		hasDotGet:     bytes.Contains(src, []byte(".get(")),
		hasPlaywright: bytes.Contains(src, []byte("playwright")),
	}
	fl.hasTempDirFallback = bytes.Contains(src, []byte("mkdtemp"))
	if isPython {
		fl.hasPyIsRelativeTo = bytes.Contains(src, []byte("is_relative_to"))
		fl.hasPyCommonpath = bytes.Contains(src, []byte("commonpath"))
		fl.hasPyRelativeTo = bytes.Contains(src, []byte("relative_to"))
		fl.hasPyParents = bytes.Contains(src, []byte(".parents"))
		fl.hasPyStartsWith = bytes.Contains(src, []byte("startswith"))
		fl.hasPyResolve = bytes.Contains(src, []byte(".resolve("))
		fl.hasPyCanonicalPathGuard = (fl.hasPyResolve || fl.hasRealpath) &&
			(fl.hasPyIsRelativeTo || fl.hasPyCommonpath || fl.hasPyRelativeTo || fl.hasPyParents || fl.hasPyStartsWith)
		fl.hasPyReSub = containsAny(src, "re.sub", ".sub(")
		fl.hasPyShlex = bytes.Contains(src, []byte("shlex"))
		fl.hasPyURLQuote = containsAny(src, "quote(", "quote_plus(", "urlencode(")
		fl.hasPyLitReassign = hasPyLiteralCollectionReassign(src)
		fl.hasPycurl = bytes.Contains(src, []byte("pycurl"))
		fl.hasUrllib3 = bytes.Contains(src, []byte("urllib3"))
		fl.hasHTTPClientMod = containsAny(src, "http.client", "HTTPConnection", "HTTPSConnection")
		fl.hasSelenium = bytes.Contains(src, []byte("selenium"))
		fl.hasAiohttp = bytes.Contains(src, []byte("aiohttp"))
		fl.hasCurlCffi = bytes.Contains(src, []byte("curl_cffi"))
	} else {
		fl.hasTSPathResolve = containsQuotedAny(src, tsPathMods...) && containsWord(src, "resolve") && containsWordAny(src, "startsWith", "relative")
		fl.hasNewURL = containsAny(src, "new URL", "URL(")
		fl.hasHostname = containsAny(src, ".hostname", ".host", ".origin")
		fl.hasDotIncludes = bytes.Contains(src, []byte(".includes("))
		fl.hasDotHas = bytes.Contains(src, []byte(".has("))
		fl.hasJSInOp = bytes.Contains(src, []byte(" in "))
		fl.hasDotReplace = containsAny(src, ".replace(", ".replaceAll(")
		fl.hasRequire = bytes.Contains(src, []byte("require("))
		fl.hasFSExtra = bytes.Contains(src, []byte("fs-extra"))
		fl.hasDeno = bytes.Contains(src, []byte("Deno."))
		fl.hasBun = bytes.Contains(src, []byte("Bun."))
		fl.hasVSCodeFS = containsAny(src, "workspace.fs", "openTextDocument", "WorkspaceEdit")
		fl.hasSuperagent = bytes.Contains(src, []byte("superagent"))
		fl.hasPuppeteer = bytes.Contains(src, []byte("puppeteer"))
	}
	return fl
}

// hasPyLiteralCollectionReassign conservatively reports whether any identifier in
// Python source src is assigned to a collection literal ({, [, (, or multiline)
// and also appears as an assignment target at least twice in the same file.
// When false, Opengrep's quadratic `$MAP = ...\n...\n$MAP = ...` reassignment guard
// cannot suppress any real literal-collection allowlist in src.
func hasPyLiteralCollectionReassign(src []byte) bool {
	assignCount := make(map[string]int, 16)
	hasColl := make(map[string]bool, 8)
	for len(src) > 0 {
		nl := bytes.IndexByte(src, '\n')
		var line []byte
		if nl < 0 {
			line = src
			src = nil
		} else {
			line = src[:nl]
			src = src[nl+1:]
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 || trimmed[0] == '#' {
			continue
		}
		// Conservative fallback on semicolon-separated statements containing '='.
		if bytes.Contains(trimmed, []byte(";")) && bytes.Contains(trimmed, []byte("=")) {
			return true
		}
		// Find all top-level single '=' tokens (handles chained `A = B = {...}` and
		// PEP 484 stringified type annotations `ALLOWED: "set[str]" = {...}`).
		depth := 0
		var eqPositions []int
		for i := 0; i < len(trimmed); i++ {
			c := trimmed[i]
			switch c {
			case '#':
				i = len(trimmed)
			case '\'', '"':
				// Skip quoted literal (e.g., stringified type annotation) without aborting the line.
				q := c
				i++
				for i < len(trimmed) && trimmed[i] != q {
					if trimmed[i] == '\\' {
						i++
					}
					i++
				}
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				if depth > 0 {
					depth--
				}
			case '=':
				if depth != 0 {
					continue
				}
				if i+1 < len(trimmed) && trimmed[i+1] == '=' {
					i++
					continue
				}
				if i > 0 {
					prev := trimmed[i-1]
					if prev == '!' || prev == '<' || prev == '>' || prev == ':' ||
						prev == '+' || prev == '-' || prev == '*' || prev == '/' ||
						prev == '%' || prev == '|' || prev == '&' || prev == '^' {
						continue
					}
				}
				eqPositions = append(eqPositions, i)
			}
		}
		if len(eqPositions) == 0 {
			continue
		}
		rhs := bytes.TrimSpace(trimmed[eqPositions[len(eqPositions)-1]+1:])
		rhsColl := len(rhs) == 0 || rhs[0] == '{' || rhs[0] == '[' || rhs[0] == '(' || rhs[0] == '\\'
		prevStart := 0
		for _, eqIdx := range eqPositions {
			lhs := bytes.TrimSpace(trimmed[prevStart:eqIdx])
			prevStart = eqIdx + 1
			if len(lhs) == 0 {
				continue
			}
			// Strip optional type annotation `NAME: Type = ...`.
			if colon := bytes.IndexByte(lhs, ':'); colon > 0 {
				lhs = bytes.TrimSpace(lhs[:colon])
			}
			// Skip attribute/subscript assignments like self.x = ... or d[k] = ...
			if bytes.ContainsAny(lhs, ".[") {
				continue
			}
			for i := 0; i < len(lhs); {
				if !isIdentByte(lhs[i]) || (lhs[i] >= '0' && lhs[i] <= '9') {
					i++
					continue
				}
				j := i + 1
				for j < len(lhs) && isIdentByte(lhs[j]) {
					j++
				}
				name := string(lhs[i:j])
				assignCount[name]++
				if rhsColl {
					hasColl[name] = true
				}
				if hasColl[name] && assignCount[name] >= 2 {
					return true
				}
				i = j
			}
		}
	}
	return false
}

func containsAny(src []byte, subs ...string) bool {
	for _, s := range subs {
		if bytes.Contains(src, []byte(s)) {
			return true
		}
	}
	return false
}

func containsWordAny(src []byte, words ...string) bool {
	for _, w := range words {
		if containsWord(src, w) {
			return true
		}
	}
	return false
}

// containsWord reports whether src contains word with non-identifier boundaries on both sides.
func containsWord(src []byte, word string) bool {
	wb := []byte(word)
	n := len(wb)
	if n == 0 || len(src) < n {
		return false
	}
	for off := 0; off <= len(src)-n; {
		idx := bytes.Index(src[off:], wb)
		if idx < 0 {
			return false
		}
		pos := off + idx
		leftOK := pos == 0 || !isIdentByte(src[pos-1])
		rightOK := pos+n == len(src) || !isIdentByte(src[pos+n])
		if leftOK && rightOK {
			return true
		}
		off = pos + 1
	}
	return false
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '$'
}

func containsQuotedAny(src []byte, mods ...string) bool {
	for _, m := range mods {
		if bytes.Contains(src, []byte(`"`+m+`"`)) || bytes.Contains(src, []byte(`'`+m+`'`)) {
			return true
		}
	}
	return false
}

func containsASCIIFold(src []byte, lower string) bool {
	n := len(lower)
	if n == 0 || len(src) < n {
		return false
	}
	first := lower[0]
	firstUpper := first - 'a' + 'A'
	for i := 0; i <= len(src)-n; i++ {
		c := src[i]
		if c != first && c != firstUpper {
			continue
		}
		matched := true
		for j := 1; j < n; j++ {
			b := src[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != lower[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func containsWordASCIIFold(src []byte, lower string) bool {
	n := len(lower)
	if n == 0 || len(src) < n {
		return false
	}
	first := lower[0]
	firstUpper := first - 'a' + 'A'
	for i := 0; i <= len(src)-n; i++ {
		c := src[i]
		if c != first && c != firstUpper {
			continue
		}
		if i > 0 && isIdentByte(src[i-1]) {
			continue
		}
		if i+n < len(src) && isIdentByte(src[i+n]) {
			continue
		}
		matched := true
		for j := 1; j < n; j++ {
			b := src[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != lower[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

var (
	tsFSMods   = []string{"node:fs", "fs", "node:fs/promises", "fs/promises"}
	tsPathMods = []string{"node:path", "path"}
)

func hasTSHTTPClient(src []byte) bool {
	return containsWordAny(src,
		"fetch", "axios", "got", "undici", "superagent", "ofetch", "ky", "WebSocket", "goto",
		"StreamableHTTPClientTransport", "SSEClientTransport",
	) || containsAny(src, "new Request(", "http2.connect") ||
		containsQuotedAny(src, "node:http", "http", "node:https", "https", "node:http2", "http2", "axios", "got", "undici", "node-fetch", "ky", "superagent", "ofetch", "ws")
}

func hasTSIPGuard(src []byte) bool {
	return containsAny(src,
		"BlockList", "ipaddr", "isPrivate", "is_private", "dns", "lookup(", "resolve4", "resolve6", "isIP", "isIPv4", "isIPv6",
		"127.", "169.254", "10.", "192.168", "fc00", "fe80", "::1", "localhost",
	)
}

func hasPyHTTPClient(src []byte) bool {
	return containsWordAny(src,
		"requests", "httpx", "urllib", "urllib3", "aiohttp", "curl_cffi", "pycurl",
		"Session", "Client", "AsyncClient", "ClientSession", "PoolManager", "ProxyManager",
		"goto", "urlopen", "urlretrieve", "HTTPConnection", "HTTPSConnection",
	)
}

func hasPyIPGuard(src []byte) bool {
	return containsAny(src,
		"ipaddress", "ip_address", "ip_network", "is_private", "is_global", "is_loopback",
		"is_reserved", "is_link_local", "is_unspecified", "is_multicast",
		"getaddrinfo", "gethostbyname", "dns", "socket", "127.", "169.254", "::1", "localhost",
	)
}

// ruleMatchesBytes is a sound over-approximation of whether an embedded YAML
// rule file can possibly produce a match on a source file with contents src.
// Every literal token check corresponds directly to syntactic sink requirements
// in the rule. Unknown rule paths conservatively return true.
func ruleMatchesBytes(ruleRel string, src []byte) bool {
	switch ruleRel {
	// --- TypeScript / JavaScript rules ---
	case "typescript/fs_read.yaml":
		return containsQuotedAny(src, tsFSMods...) && containsWordAny(src,
			"readFile", "readFileSync", "readdir", "readdirSync", "createReadStream", "open", "openSync",
		)
	case "typescript/fs_read_sinks_extra.yaml":
		return (containsQuotedAny(src, tsFSMods...) && containsWordAny(src,
			"readFile", "readFileSync", "readdir", "readdirSync", "createReadStream", "open", "openSync",
			"stat", "statSync", "lstat", "lstatSync", "access", "accessSync", "realpath", "realpathSync", "readlink", "readlinkSync",
		)) ||
			(containsQuotedAny(src, "fs-extra") && containsAny(src, "read", "createReadStream", "pathExists", "stat", "lstat", "access", "realpath", "readlink")) ||
			containsAny(src, "Deno.read", "Bun.file", "workspace.fs", "openTextDocument")
	case "typescript/fs_write_taint.yaml":
		return containsQuotedAny(src, append(slices.Clone(tsFSMods), "fs-extra")...) && containsWordAny(src,
			"writeFile", "writeFileSync", "appendFile", "appendFileSync", "createWriteStream",
			"copyFile", "copyFileSync", "cp", "cpSync", "rename", "renameSync",
			"open", "openSync", "truncate", "truncateSync", "chmod", "chmodSync", "mkdir", "mkdirSync",
			"outputFile", "outputFileSync", "writeJson", "writeJsonSync", "writeJSON", "writeJSONSync",
			"ensureFile", "ensureFileSync", "ensureDir", "ensureDirSync", "move", "moveSync", "copy", "copySync",
		)
	case "typescript/fs_write_sinks_extra.yaml":
		return (containsQuotedAny(src, append(slices.Clone(tsFSMods), "fs-extra")...) && containsAny(src,
			"write", "append", "output", "copy", "cp", "move", "ensure", "mkdir", "createWriteStream", "rename", "open", "truncate", "chmod",
		)) || containsAny(src, "Deno.write", "Bun.write", "workspace.fs", "WorkspaceEdit", "createFile", "renameFile")
	case "typescript/fs_delete_taint.yaml":
		return containsQuotedAny(src, append(slices.Clone(tsFSMods), "fs-extra")...) && containsWordAny(src,
			"unlink", "unlinkSync", "rmdir", "rmdirSync", "rm", "rmSync", "remove", "removeSync", "emptyDir", "emptyDirSync",
		)
	case "typescript/fs_delete_sinks_extra.yaml":
		return (containsQuotedAny(src, append(slices.Clone(tsFSMods), "fs-extra")...) && containsWordAny(src,
			"unlink", "unlinkSync", "rmdir", "rmdirSync", "rm", "rmSync", "remove", "removeSync", "emptyDir", "emptyDirSync",
		)) || containsAny(src, "Deno.remove", "workspace.fs")
	case "typescript/contract_fs_write.yaml":
		return (containsQuotedAny(src, append(slices.Clone(tsFSMods), "fs-extra")...) && containsAny(src,
			"write", "append", "unlink", "rmdir", "rm", "mkdir", "chmod", "rename", "copy", "cp",
			"createWriteStream", "open", "truncate", "remove", "emptyDir", "output", "move", "ensure",
		)) || containsAny(src, "Deno.write", "Deno.remove", "Bun.write", "workspace.fs", "WorkspaceEdit")
	case "typescript/fs_weak_guard_dotdot.yaml":
		return containsWordAny(src, "replace", "replaceAll") && (bytes.Contains(src, []byte("..")) || bytes.Contains(src, []byte(`\.`)))
	case "typescript/fs_weak_guard_lexical.yaml":
		return containsQuotedAny(src, tsPathMods...) && containsWord(src, "resolve") && containsWordAny(src, "startsWith", "relative")
	case "typescript/fs_weak_guard_prefix.yaml":
		return containsWord(src, "startsWith") && containsWordAny(src, "resolve", "normalize", "realpath", "realpathSync")
	case "typescript/fs_weak_guard_join.yaml":
		return containsQuotedAny(src, tsPathMods...) && containsWord(src, "join")
	case "typescript/cmd_taint.yaml":
		return containsQuotedAny(src, "node:child_process", "child_process", "execa", "shelljs", "node:vm", "vm") ||
			containsWordAny(src, "eval", "Function", "execa", "execaCommand", "execaSync", "execaCommandSync", "runInThisContext", "runInNewContext", "runInContext", "StdioClientTransport")
	case "typescript/cmd_arg_taint.yaml":
		return containsQuotedAny(src, "node:child_process", "child_process", "execa", "simple-git", "playwright", "puppeteer", "puppeteer-core", "playwright-core") ||
			containsWordAny(src, "execFile", "execFileSync", "spawn", "spawnSync", "execa", "execaSync", "simpleGit", "launch", "StdioClientTransport",
				"docker", "podman", "kubectl")
	case "typescript/cmd_powershell_taint.yaml":
		return containsASCIIFold(src, "powershell") || containsASCIIFold(src, "pwsh") ||
			containsAny(src, "-EncodedCommand", "-Command", "-encodedcommand", "-command")
	case "typescript/cmd_sinks_extra.yaml":
		return containsQuotedAny(src, "node:child_process", "child_process", "execa", "shelljs") ||
			containsWordAny(src, "exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync", "fork", "execa", "Command", "osascript",
				"docker", "podman", "kubectl")
	case "typescript/code_eval_bridge.yaml":
		return containsWordAny(src,
			"eval", "Function", "runInThisContext", "runInNewContext", "runInContext", "Script",
			"osascript", "executeJxa", "runJxa", "runAppleScript", "systemEvents",
			"executeInElectron", "runFunctionSourceInAppService", "executeIPCCommand", "executeScript",
			"sendCommand", "execPythonScript", "execNodeMethod",
			"node-serialize", "unserialize", "ejs", "pug", "nunjucks", "renderString",
			"pyodide", "runPython", "runPythonAsync", "vm2", "NodeVM", "isolated-vm", "compileScript",
		) || containsAny(src, "import(", "require(", "Runtime.evaluate", ".call(\"execute\"", ".call('execute'") ||
			containsASCIIFold(src, "applescript") || containsASCIIFold(src, "jxa") ||
			(containsASCIIFold(src, "execute") && (containsASCIIFold(src, "script") || containsASCIIFold(src, "code") || containsASCIIFold(src, "python") || containsASCIIFold(src, "node") || containsASCIIFold(src, "js") || containsASCIIFold(src, "ipc") || containsASCIIFold(src, "electron") || containsASCIIFold(src, "function"))) ||
			(containsASCIIFold(src, "run") && (containsASCIIFold(src, "script") || containsASCIIFold(src, "code") || containsASCIIFold(src, "python") || containsASCIIFold(src, "node") || containsASCIIFold(src, "function"))) ||
			(containsASCIIFold(src, "exec") && (containsASCIIFold(src, "script") || containsASCIIFold(src, "code") || containsASCIIFold(src, "python") || containsASCIIFold(src, "node")))
	case "typescript/contract_exec_net.yaml":
		return containsQuotedAny(src, "node:child_process", "child_process", "execa", "shelljs", "node:vm", "vm",
			"node:http", "http", "node:https", "https", "node:http2", "http2", "node:net", "net", "node:tls", "tls", "node:dgram", "dgram",
			"axios", "got", "undici", "node-fetch", "ky", "superagent", "ofetch", "ws",
		) || containsWordAny(src, "eval", "Function", "fetch", "WebSocket", "axios", "got", "undici", "superagent", "ofetch", "ky")
	case "typescript/env_leak.yaml":
		return bytes.Contains(src, []byte("process.env"))
	case "typescript/return_secret_taint.yaml":
		source := containsAny(src, "process.env", ".aws/credentials", "serviceaccount/token", ".env", "id_rsa", "credentials.json") ||
			(containsWord(src, "headers") && containsASCIIFold(src, "authorization"))
		sink := containsWordAny(src, "return", "TextContent", "CallToolResult") || containsAny(src, "content:")
		return source || sink
	case "typescript/sql_taint.yaml":
		return (containsWordAny(src, "query", "execute", "raw", "unsafe", "exec", "prepare") ||
			containsAny(src, "RawUnsafe")) &&
			containsAnySQLKeyword(src)
	case "typescript/oauth_taint.yaml":
		return containsAny(src, "redirect", "Location", "location", "Authorization", "authorization", "Bearer", "bearer")
	case "typescript/sampling_taint.yaml":
		return containsAny(src, "create_message", "createMessage", "system_prompt", "systemPrompt", "sample")
	case "typescript/ssrf_redirect_taint.yaml":
		return hasTSHTTPClient(src) && hasTSIPGuard(src)
	case "typescript/ssrf_taint.yaml", "typescript/ssrf_sinks_extra.yaml":
		return hasTSHTTPClient(src)

	// --- Python rules ---
	case "python/fs_read.yaml":
		return containsWordAny(src, "open", "read_text", "read_bytes")
	case "python/fs_read_sinks_extra.yaml":
		return containsWordAny(src,
			"read_text", "read_bytes", "aiofiles", "open", "Open", "Path", "glob", "rglob", "listdir", "scandir", "walk",
			"tarfile", "zipfile", "load", "load_workbook", "open_ifc", "from_file",
			"read_csv", "read_json", "read_parquet", "read_excel", "read_table", "read_fwf",
			"imread", "Image", "fitz", "pymupdf", "h5py", "File", "cv2",
		)
	case "python/fs_write_taint.yaml":
		return containsWordAny(src, "open", "write_text", "write_bytes", "aiofiles", "shutil", "copy2", "copyfile", "copytree", "mkdir", "makedirs", "touch", "chmod", "tarfile", "zipfile", "extract", "extractall", "rename", "Path", "pathlib") ||
			containsAny(src, "os.replace", "os.rename", "os.open")
	case "python/fs_write_sinks_extra.yaml":
		return containsWordAny(src, "write_text", "write_bytes", "aiofiles", "open", "Path", "pathlib", "shutil", "rename", "mkdir", "touch", "dump", "to_csv", "to_json", "save", "imwrite", "writelines") ||
			containsAny(src, "os.replace", "os.rename")
	case "python/fs_delete_taint.yaml":
		return containsWordAny(src, "remove", "unlink", "rmdir", "rmtree", "removedirs")
	case "python/fs_delete_sinks_extra.yaml":
		return containsWordAny(src, "remove", "unlink", "rmdir", "rmtree", "removedirs", "shutil", "aiofiles") ||
			(containsWord(src, "Path") && containsWordAny(src, "unlink", "rmdir", "rmtree"))
	case "python/contract_fs_write.yaml":
		return containsWordAny(src, "open", "Path", "write_text", "write_bytes", "unlink", "rmdir", "mkdir", "touch", "rename", "chmod", "shutil", "remove", "removedirs", "makedirs", "aiofiles", "tarfile", "zipfile") ||
			containsAny(src, "os.replace")
	case "python/fs_weak_guard_dotdot.yaml":
		return (containsWord(src, "replace") && bytes.Contains(src, []byte(".."))) ||
			(containsAny(src, "re.sub", ".sub(") && bytes.Contains(src, []byte(`\.`)))
	case "python/fs_weak_guard_join.yaml":
		return containsWord(src, "join")
	case "python/fs_weak_guard_lexical.yaml":
		return containsWordAny(src, "abspath", "normpath")
	case "python/fs_weak_guard_prefix.yaml":
		return containsWord(src, "startswith")
	case "python/cmd_taint.yaml":
		return containsWordAny(src, "subprocess", "system", "popen", "create_subprocess_shell", "eval", "exec", "compile", "Popen", "check_call", "check_output", "StdioServerParameters") ||
			containsAny(src, "shell=True", `"/bin/sh"`, `'/bin/sh'`, `"/bin/bash"`, `'/bin/bash'`, `"sh"`, `'sh'`, `"bash"`, `'bash'`)
	case "python/cmd_arg_taint.yaml":
		return containsWordAny(src, "subprocess", "create_subprocess_exec", "Popen", "check_call", "check_output", "playwright", "pyppeteer", "Repo", "Git", "StdioServerParameters",
			"docker", "podman", "kubectl") ||
			containsAny(src, ".git.", "launch(", "launch_persistent_context")
	case "python/cmd_sinks_extra.yaml":
		return containsWordAny(src, "pty", "spawn", "subprocess", "execv", "execve", "execvp", "execvpe", "execl", "execle", "execlp", "execlpe", "spawnl", "spawnv", "popen", "system", "create_subprocess_exec", "create_subprocess_shell", "Popen", "check_call", "check_output",
			"docker", "podman", "kubectl") ||
			containsAny(src, "subprocess_shell", "subprocess_exec")
	case "python/code_eval_bridge.yaml":
		return containsWordAny(src,
			"pickle", "dill", "cloudpickle", "joblib", "marshal", "yaml", "unsafe_load_all", "full_load",
			"read_pickle", "jinja2", "mako", "Template", "from_string",
			"import_module", "importlib", "__import__", "jsonpickle", "torch", "subprocess",
			"inject_script", "_safe_execute", "execute_cdp_cmd",
		) || (containsASCIIFold(src, "execute") && (containsASCIIFold(src, "script") || containsASCIIFold(src, "code") || containsASCIIFold(src, "lua") || containsASCIIFold(src, "tcl") || containsASCIIFold(src, "js") || containsASCIIFold(src, "python") || containsASCIIFold(src, "node") || containsASCIIFold(src, "function"))) ||
			(containsASCIIFold(src, "run") && (containsASCIIFold(src, "script") || containsASCIIFold(src, "code") || containsASCIIFold(src, "python") || containsASCIIFold(src, "node") || containsASCIIFold(src, "function") || containsASCIIFold(src, "js"))) ||
			(containsASCIIFold(src, "exec") && (containsASCIIFold(src, "script") || containsASCIIFold(src, "code") || containsASCIIFold(src, "python") || containsASCIIFold(src, "node")))
	case "python/contract_exec_net.yaml":
		return containsWordAny(src,
			"subprocess", "system", "popen", "create_subprocess_shell", "create_subprocess_exec", "eval", "exec", "compile",
			"requests", "httpx", "urllib", "urllib3", "aiohttp", "socket", "http", "websockets", "pycurl", "curl_cffi",
		)
	case "python/contract_indirect.yaml":
		return containsWordAny(src, "request", "execute", "executemany", "executescript")
	case "python/env_leak.yaml":
		return containsWordAny(src, "environ", "getenv")
	case "python/return_secret_taint.yaml":
		source := containsAny(src, "os.getenv", "os.environ", ".aws/credentials", "serviceaccount/token", ".env", "id_rsa", "credentials.json") ||
			(containsWord(src, "headers") && containsASCIIFold(src, "authorization"))
		sink := containsWordAny(src, "return", "TextContent", "CallToolResult")
		return source || sink
	case "python/sql_taint.yaml":
		return containsWordAny(src, "execute", "executemany", "executescript", "scalars", "scalar", "raw", "text", "query") &&
			containsAnySQLKeyword(src)
	case "python/oauth_taint.yaml":
		return containsAny(src, "Redirect", "redirect", "Location", "location", "Authorization", "authorization", "Bearer", "bearer")
	case "python/sampling_taint.yaml":
		return containsAny(src, "create_message", "createMessage", "system_prompt", "systemPrompt", "sample")
	case "python/ssrf_redirect_taint.yaml":
		return hasPyHTTPClient(src) && hasPyIPGuard(src)
	case "python/ssrf_taint.yaml":
		return hasPyHTTPClient(src)
	case "python/ssrf_sinks_aiohttp.yaml":
		return containsWordAny(src, "aiohttp", "ClientSession", "ws_connect")
	case "python/ssrf_sinks_media.yaml":
		return containsWordAny(src, "yt_dlp", "YoutubeDL", "extract_info", "crawl4ai", "arun", "playwright", "selenium", "pyppeteer", "goto", "urlretrieve", "download", "fetch", "Image", "VideoCapture", "read_csv", "read_json", "read_html", "feedparser", "trafilatura", "newspaper", "bs4", "BeautifulSoup", "webdriver", "browser")
	case "python/ssrf_sinks_sessions.yaml":
		return containsWordAny(src, "requests", "httpx", "curl_cffi", "Session", "Client", "AsyncClient", "AsyncSession", "session", "client")
	case "python/ssrf_sinks_urllib.yaml":
		return containsWordAny(src, "urllib", "urllib3", "urlopen", "urlretrieve", "PoolManager", "ProxyManager", "HTTPConnection", "HTTPSConnection", "build_opener", "OpenerDirector")
	default:
		return true
	}
}

type interfileLangFlags struct {
	hasSQLKeyword       bool
	hasPowerShellBinary bool
}

func hasPowerShellBinaryToken(src []byte) bool {
	return containsASCIIFold(src, "powershell") || containsASCIIFold(src, "pwsh")
}

func hasTSPowerShellSink(src []byte) bool {
	return containsQuotedAny(src, "node:child_process", "child_process", "execa") ||
		containsWordAny(src, "spawn", "spawnSync", "execFile", "execFileSync", "execa", "execaSync")
}

func isASCIIPrefix(candidate, full string, minLen int) bool {
	return len(candidate) >= minLen && len(candidate) <= len(full) && full[:len(candidate)] == candidate
}

func isPowerShellFlagName(b []byte) bool {
	if len(b) == 0 || len(b) > len("encodedcommand") {
		return false
	}
	var buf [len("encodedcommand")]byte
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c < 'a' || c > 'z' {
			return false
		}
		buf[i] = c
	}
	s := string(buf[:len(b)])
	switch s {
	case "c", "e", "ec":
		return true
	default:
		return isASCIIPrefix(s, "command", 2) || isASCIIPrefix(s, "encodedcommand", 3)
	}
}

func hasPowerShellFlagToken(src []byte) bool {
	if containsASCIIFold(src, "-command") || containsASCIIFold(src, "-encodedcommand") || containsASCIIFold(src, "-encoded") {
		return true
	}
	for i := 0; i+3 <= len(src); i++ {
		q := src[i]
		if (q != '"' && q != '\'' && q != '`') || src[i+1] != '-' {
			continue
		}
		rest := src[i+2:]
		limit := min(len(rest), len("encodedcommand")+1)
		for j := 0; j < limit; j++ {
			if rest[j] == q {
				if isPowerShellFlagName(rest[:j]) {
					return true
				}
				break
			}
		}
	}
	return false
}

// ruleMatchesInterfileFile matches candidate sink files when interfile mode is enabled.
// For sql_taint rules, SQL text construction (SQL_TEXT/QUERY source) and DB execution
// (.query/.execute sink) may reside in separate modules, so sink-call files are matched
// whenever any file in the language partition contains a SQL keyword. Similarly,
// cmd_powershell_taint matches spawn/exec sink files with PowerShell flags when another
// module in the language partition defines the PowerShell executable token.
func ruleMatchesInterfileFile(ruleRel string, src []byte, langFlags interfileLangFlags) bool {
	switch ruleRel {
	case "typescript/sql_taint.yaml":
		return langFlags.hasSQLKeyword && (containsWordAny(src, "query", "execute", "raw", "unsafe", "exec", "prepare") ||
			containsAny(src, "RawUnsafe"))
	case "python/sql_taint.yaml":
		return langFlags.hasSQLKeyword && containsWordAny(src, "execute", "executemany", "executescript", "scalars", "scalar", "raw", "text", "query")
	case "typescript/cmd_powershell_taint.yaml":
		if ruleMatchesBytes(ruleRel, src) {
			return true
		}
		return langFlags.hasPowerShellBinary && hasTSPowerShellSink(src) && hasPowerShellFlagToken(src)
	default:
		return ruleMatchesBytes(ruleRel, src)
	}
}

func containsAnySQLKeyword(src []byte) bool {
	for _, kw := range []string{
		"select", "insert", "update", "delete", "create", "alter", "drop",
		"replace", "pragma", "explain", "begin", "commit", "rollback", "attach",
		"detach", "values", "merge", "truncate", "grant", "revoke",
	} {
		if containsWordASCIIFold(src, kw) {
			return true
		}
	}
	// WITH ... AS, SET ... =, CALL(...) are common English words; require tighter tokens.
	if containsWordASCIIFold(src, "with") && containsWordASCIIFold(src, "as") && containsWordASCIIFold(src, "select") {
		return true
	}
	if containsWordASCIIFold(src, "set") && bytes.Contains(src, []byte("=")) && containsASCIIFold(src, "set ") {
		return true
	}
	if containsASCIIFold(src, "call ") || containsASCIIFold(src, "call(") {
		return true
	}
	return false
}

// ruleLang returns the language directory prefix ("python" or "typescript") of a rule path.
func ruleLang(ruleRel string) string {
	if strings.HasPrefix(ruleRel, "python/") {
		return model.LangPython
	}
	if strings.HasPrefix(ruleRel, "typescript/") {
		return model.LangTypeScript
	}
	return ""
}

var (
	allRulesOnce sync.Once
	allRulePaths []string
	allRuleData  map[string][]byte
	allRulesErr  error
)

func loadEmbeddedRules() ([]string, map[string][]byte, error) {
	allRulesOnce.Do(func() {
		rulesFS, err := fs.Sub(assets, "rules")
		if err != nil {
			allRulesErr = err
			return
		}
		data := make(map[string][]byte, 64)
		var paths []string
		err = fs.WalkDir(rulesFS, ".", func(rel string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || d.IsDir() || !strings.HasSuffix(rel, ".yaml") {
				return walkErr
			}
			b, err := fs.ReadFile(rulesFS, rel)
			if err != nil {
				return err
			}
			paths = append(paths, rel)
			data[rel] = b
			return nil
		})
		if err != nil {
			allRulesErr = err
			return
		}
		slices.Sort(paths)
		allRulePaths = paths
		allRuleData = data
	})
	return allRulePaths, allRuleData, allRulesErr
}

// pruneRuleYAML removes sanitizer items and weak-guard realpath exemptions that
// cannot possibly match any file in the target scope described by flags.
// It operates via pure-Go indentation-based YAML block slicing (zero external deps).
func pruneRuleYAML(ruleRel string, raw []byte, flags scopeFlags) []byte {
	lines := strings.Split(string(raw), "\n")
	var out strings.Builder
	out.Grow(len(raw))

	isWeakGuard := strings.Contains(ruleRel, "fs_weak_guard_")
	isPython := strings.HasPrefix(ruleRel, "python/")

	i := 0
	for i < len(lines) {
		line := lines[i]
		trimmed := strings.TrimSpace(line)

		if trimmed == "sanitizers:" || trimmed == "pattern-sanitizers:" {
			headerIndent := leadingSpaces(line)
			out.WriteString(line)
			out.WriteByte('\n')
			i++
			kept, nextIdx := pruneListSection(lines, i, headerIndent, func(block string) bool {
				return sanitizerCanMatch(block, flags, isPython)
			})
			if len(kept) == 0 {
				s := out.String()
				out.Reset()
				out.WriteString(strings.TrimSuffix(s, "\n"))
				out.WriteString(" []\n")
			} else {
				for _, b := range kept {
					if isPython {
						b = refinePySanitizerBlock(b, flags)
					}
					out.WriteString(b)
				}
			}
			i = nextIdx
			continue
		}

		// Prune unreachable sink alternatives in sinks: / pattern-sinks: (never emptying the section).
		// Also prune top-level pattern-either: branches in search-mode contract rules (indent 4).
		if trimmed == "sinks:" || trimmed == "pattern-sinks:" || (trimmed == "pattern-either:" && leadingSpaces(line) == 4) {
			headerIndent := leadingSpaces(line)
			out.WriteString(line)
			out.WriteByte('\n')
			i++
			kept, nextIdx := pruneListSection(lines, i, headerIndent, func(block string) bool {
				return sinkCanMatch(block, flags, isPython)
			})
			if len(kept) == 0 {
				// Never leave a rule with zero sinks; fall back to original items.
				for k := i; k < nextIdx; k++ {
					out.WriteString(lines[k])
					out.WriteByte('\n')
				}
			} else {
				for _, b := range kept {
					if isWeakGuard && !flags.hasRealpath {
						b = pruneWeakGuardRealpathExemptions(b)
					}
					out.WriteString(b)
				}
			}
			i = nextIdx
			continue
		}

		// In fs_weak_guard_*.yaml, prune `not:` exemption items that require `realpath`
		// exclusively (never pruning blocks that also exempt `resolve` or loop guards).
		if isWeakGuard && !flags.hasRealpath && trimmed == "- not:" {
			itemIndent := leadingSpaces(line)
			end := findBlockEnd(lines, i, itemIndent)
			block := strings.Join(lines[i:end], "\n") + "\n"
			if isRealpathOnlyExemption(block) {
				i = end
				continue
			}
		}

		out.WriteString(line)
		if i < len(lines)-1 {
			out.WriteByte('\n')
		}
		i++
	}
	return []byte(out.String())
}

func isRealpathOnlyExemption(sub string) bool {
	if !strings.Contains(sub, "realpath") {
		return false
	}
	if strings.Contains(sub, "while (") || strings.Contains(sub, `while ".."`) {
		return false
	}
	// Do not prune exemptions that also accept non-realpath `resolve` (e.g. fs_weak_guard_join.yaml).
	if strings.Contains(sub, "|(?:") && strings.Contains(sub, "resolve") {
		return false
	}
	return true
}

func pruneWeakGuardRealpathExemptions(block string) string {
	if !strings.Contains(block, "realpath") {
		return block
	}
	lines := strings.Split(strings.TrimSuffix(block, "\n"), "\n")
	var out strings.Builder
	out.Grow(len(block))
	for i := 0; i < len(lines); {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "- not:" {
			itemIndent := leadingSpaces(lines[i])
			end := findBlockEnd(lines, i, itemIndent)
			sub := strings.Join(lines[i:end], "\n")
			if isRealpathOnlyExemption(sub) {
				i = end
				continue
			}
		}
		out.WriteString(lines[i])
		out.WriteByte('\n')
		i++
	}
	return out.String()
}

// refinePySanitizerBlock removes provably-unreachable sub-clauses inside a kept
// Python sanitizer block:
//  1. Quadratic `$ALLOWED = ...\n...\n$ALLOWED = ...` / `$MAP = ...\n...\n$MAP = ...`
//     reassignment guards when no collection-assigned identifier is reassigned in scope.
//  2. Unreachable path-guard branches (`is_relative_to`, `commonpath`, `relative_to`,
//     `.parents`, `startswith`) inside nested `pattern-either:` lists.
func refinePySanitizerBlock(block string, flags scopeFlags) string {
	needReassignStrip := !flags.hasPyLitReassign && (strings.Contains(block, "$ALLOWED = ...") || strings.Contains(block, "$MAP = ..."))
	needPathBranchStrip := strings.Contains(block, "is_relative_to") && strings.Contains(block, "commonpath") &&
		(!flags.hasPyIsRelativeTo || !flags.hasPyCommonpath || !flags.hasPyRelativeTo || !flags.hasPyParents || !flags.hasPyStartsWith)
	if !needReassignStrip && !needPathBranchStrip {
		return block
	}

	lines := strings.Split(strings.TrimSuffix(block, "\n"), "\n")
	var out strings.Builder
	out.Grow(len(block))

	for i := 0; i < len(lines); {
		line := lines[i]
		trimmed := strings.TrimSpace(line)

		if needReassignStrip && strings.HasPrefix(trimmed, "- pattern-not-inside:") {
			itemIndent := leadingSpaces(line)
			end := findBlockEnd(lines, i, itemIndent)
			sub := strings.Join(lines[i:end], "\n")
			if isPyQuadraticReassignGuard(sub) {
				i = end
				continue
			}
		}

		if needPathBranchStrip && trimmed == "- pattern-either:" {
			headerIndent := leadingSpaces(line)
			kept, nextIdx := pruneListSection(lines, i+1, headerIndent, func(sub string) bool {
				return pyPathGuardBranchCanMatch(sub, flags)
			})
			if len(kept) > 0 {
				out.WriteString(line)
				out.WriteByte('\n')
				for _, k := range kept {
					out.WriteString(k)
				}
				i = nextIdx
				continue
			}
		}

		out.WriteString(line)
		out.WriteByte('\n')
		i++
	}
	return out.String()
}

func isPyQuadraticReassignGuard(sub string) bool {
	if strings.Count(sub, "$ALLOWED = ...") >= 2 && !strings.Contains(sub, "$KEY") && !strings.Contains(sub, "$MUTATOR") {
		return true
	}
	if strings.Count(sub, "$MAP = ...") >= 2 && !strings.Contains(sub, "$KEY") && !strings.Contains(sub, "$MUTATOR") {
		return true
	}
	return false
}

func pyPathGuardBranchCanMatch(sub string, flags scopeFlags) bool {
	// Only prune leaf `- pattern:` branches (never composite `- patterns:` wrappers).
	firstTrim := strings.TrimSpace(strings.SplitN(sub, "\n", 2)[0])
	if !strings.HasPrefix(firstTrim, "- pattern:") {
		return true
	}
	if !flags.hasPyIsRelativeTo && strings.Contains(sub, ".is_relative_to(") {
		return false
	}
	if !flags.hasPyCommonpath && strings.Contains(sub, "commonpath(") {
		return false
	}
	if !flags.hasPyRelativeTo && strings.Contains(sub, ".relative_to(") {
		return false
	}
	if !flags.hasPyParents && strings.Contains(sub, ".parents") {
		return false
	}
	if !flags.hasPyStartsWith && strings.Contains(sub, ".startswith(") {
		return false
	}
	return true
}

// sinkCanMatch returns false only when every matching execution of a top-level
// sink item literally requires a library/API token absent from flags.
func sinkCanMatch(block string, flags scopeFlags, isPython bool) bool {
	if isPython {
		if !flags.hasPycurl && strings.Contains(block, "pycurl.") {
			return false
		}
		if !flags.hasUrllib3 && strings.Contains(block, "urllib3.") && !strings.Contains(block, "requests.") && !strings.Contains(block, "httpx.") {
			return false
		}
		if !flags.hasHTTPClientMod && strings.Contains(block, "http.client.") {
			return false
		}
		if !flags.hasPlaywright && strings.Contains(block, "playwright") && !strings.Contains(block, "selenium") {
			return false
		}
		if !flags.hasSelenium && strings.Contains(block, "selenium") && !strings.Contains(block, "playwright") {
			return false
		}
		if !flags.hasAiohttp && strings.Contains(block, "aiohttp") && !strings.Contains(block, "requests") && !strings.Contains(block, "httpx") && !strings.Contains(block, "curl_cffi") {
			return false
		}
		if !flags.hasCurlCffi && strings.Contains(block, "curl_cffi") && !strings.Contains(block, "requests.") && !strings.Contains(block, "httpx.") && !strings.Contains(block, "aiohttp.") {
			return false
		}
		return true
	}
	if !flags.hasFSExtra && (strings.Contains(block, `"fs-extra"`) || strings.Contains(block, `'fs-extra'`)) {
		return false
	}
	if !flags.hasDeno && strings.Contains(block, "Deno.") {
		return false
	}
	if !flags.hasBun && strings.Contains(block, "Bun.") {
		return false
	}
	if !flags.hasVSCodeFS && (strings.Contains(block, "workspace.fs") || strings.Contains(block, "openTextDocument") || strings.Contains(block, "WorkspaceEdit")) {
		return false
	}
	if !flags.hasSuperagent && (strings.Contains(block, `"superagent"`) || strings.Contains(block, `'superagent'`)) &&
		!strings.Contains(block, "got") && !strings.Contains(block, "axios") && !strings.Contains(block, "fetch") {
		return false
	}
	if !flags.hasPlaywright && strings.Contains(block, "playwright") && !strings.Contains(block, "puppeteer") {
		return false
	}
	if !flags.hasPuppeteer && strings.Contains(block, "puppeteer") && !strings.Contains(block, "playwright") {
		return false
	}
	return true
}

func leadingSpaces(s string) int {
	n := 0
	for n < len(s) && s[n] == ' ' {
		n++
	}
	return n
}

func isBlankOrComment(s string) bool {
	t := strings.TrimSpace(s)
	return t == "" || strings.HasPrefix(t, "#")
}

func findBlockEnd(lines []string, start, itemIndent int) int {
	j := start + 1
	for j < len(lines) {
		if isBlankOrComment(lines[j]) {
			j++
			continue
		}
		ind := leadingSpaces(lines[j])
		if ind <= itemIndent {
			break
		}
		j++
	}
	return j
}

func pruneListSection(lines []string, start, headerIndent int, keep func(block string) bool) ([]string, int) {
	i := start
	for i < len(lines) && isBlankOrComment(lines[i]) {
		i++
	}
	if i >= len(lines) {
		return nil, i
	}
	itemIndent := leadingSpaces(lines[i])
	if itemIndent < headerIndent || !strings.HasPrefix(strings.TrimSpace(lines[i]), "- ") {
		return nil, start
	}

	var kept []string
	for i < len(lines) {
		commentStart := i
		for i < len(lines) && isBlankOrComment(lines[i]) {
			i++
		}
		if i >= len(lines) {
			break
		}
		ind := leadingSpaces(lines[i])
		if ind < itemIndent || (ind == itemIndent && !strings.HasPrefix(strings.TrimSpace(lines[i]), "- ")) {
			i = commentStart
			break
		}
		if ind > itemIndent {
			i = commentStart
			break
		}
		end := findBlockEnd(lines, i, itemIndent)
		trimmedEnd := end
		for trimmedEnd > i+1 && isBlankOrComment(lines[trimmedEnd-1]) {
			trimmedEnd--
		}
		block := strings.Join(lines[i:trimmedEnd], "\n") + "\n"
		if keep(block) {
			kept = append(kept, block)
		}
		i = trimmedEnd
	}
	return kept, i
}

// sanitizerCanMatch returns false only when every matching execution of block
// mathematically requires a token absent from flags.
func sanitizerCanMatch(block string, flags scopeFlags, isPython bool) bool {
	if !flags.hasRealpath && strings.Contains(block, "realpath") &&
		(strings.Contains(block, "realpathSync") || strings.Contains(block, "os.path.realpath") || strings.Contains(block, "$REAL_ROOT")) &&
		!strings.Contains(block, "is_relative_to") && !strings.Contains(block, ".relative_to(") {
		return false
	}
	if !flags.hasFileType && (strings.Contains(block, `"file-type"`) || strings.Contains(block, `'file-type'`)) {
		return false
	}
	if strings.Contains(block, "BlockList") || strings.Contains(block, "ipaddr") ||
		strings.Contains(block, "isPrivate") || strings.Contains(block, "ipaddress") {
		if strings.Contains(block, "new URL") || strings.Contains(block, ".hostname") {
			if !flags.hasIPGuard && !flags.hasNewURL && !flags.hasHostname {
				return false
			}
		} else if !flags.hasIPGuard {
			return false
		}
	}
	if !flags.hasBaseURL && (strings.Contains(block, "baseURL") || strings.Contains(block, "base_url")) {
		return false
	}
	if !flags.hasURLParse && strings.Contains(block, "urlparse") && strings.Contains(block, "urlsplit") {
		return false
	}
	if !flags.hasBasename && strings.Contains(block, "basename(") {
		return false
	}
	if !flags.hasDigest && (strings.Contains(block, `digest("hex")`) || strings.Contains(block, `digest('hex')`)) {
		return false
	}
	if !flags.hasTempDirFallback && strings.Contains(block, "mkdtemp") {
		return false
	}
	if !flags.hasSQLSelect && strings.Contains(block, `SELECT|WITH`) {
		return false
	}
	if isPython {
		if !flags.hasPyCanonicalPathGuard &&
			strings.Contains(block, "is_relative_to") && strings.Contains(block, "commonpath") {
			return false
		}
		if ((!flags.hasPyResolve && !flags.hasRealpath) || (!flags.hasPyIsRelativeTo && !flags.hasPyRelativeTo)) &&
			strings.Contains(block, "is_relative_to") && strings.Contains(block, "relative_to") && !strings.Contains(block, "commonpath") {
			return false
		}
		if !flags.hasPyReSub && strings.Contains(block, "re.sub(") {
			return false
		}
		if !flags.hasPyShlex && strings.Contains(block, "shlex.quote(") {
			return false
		}
		if !flags.hasPyURLQuote && (strings.Contains(block, "urllib.parse.quote") || strings.Contains(block, "quote_plus(")) {
			return false
		}
		return true
	}
	// TypeScript / JavaScript only sanitizer checks.
	if !flags.hasTSPathResolve && strings.Contains(block, "resolve(") &&
		(strings.Contains(block, "relative(") || strings.Contains(block, "startsWith(")) &&
		!strings.Contains(block, "realpath") {
		return false
	}
	if !flags.hasDotReplace && strings.Contains(block, ".replace(") && !strings.Contains(block, "basename(") {
		return false
	}
	if !flags.hasDotIncludes && strings.Contains(block, ".includes($ID)") {
		return false
	}
	if !flags.hasDotHas && strings.Contains(block, ".has($ID)") {
		return false
	}
	if !flags.hasJSInOp && strings.Contains(block, "$ID in $ALLOWED") {
		return false
	}
	if !flags.hasDotGet && strings.Contains(block, ".get($ID)") && !strings.Contains(block, "[$ID]") {
		return false
	}
	if !flags.hasSplit && strings.Contains(block, `.split(/[\\/]/)`) {
		return false
	}
	if !flags.hasSetOrMap && strings.Contains(block, "new\\s+Set") && !strings.Contains(block, `^\{\s*`) && !strings.Contains(block, `^\[\s*`) {
		return false
	}
	return true
}

func stripInterfileOption(raw []byte) []byte {
	if !bytes.Contains(raw, []byte("taint_interfile: true")) {
		return raw
	}
	return bytes.ReplaceAll(raw, []byte("taint_interfile: true"), []byte("taint_interfile: false"))
}

func safeForPathsInclude(paths []string) bool {
	if len(paths) == 0 {
		return false
	}
	for _, p := range paths {
		if p == "" || strings.ContainsAny(p, "*?[]{}\"'\\\n\r") {
			return false
		}
	}
	return true
}

func injectPathsInclude(raw []byte, relPaths []string) []byte {
	if !safeForPathsInclude(relPaths) {
		return raw
	}
	lines := strings.Split(string(raw), "\n")
	var out strings.Builder
	out.Grow(len(raw) + len(relPaths)*32)

	for i := 0; i < len(lines); i++ {
		line := lines[i]
		out.WriteString(line)
		if i < len(lines)-1 {
			out.WriteByte('\n')
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "- id:") {
			propIndent := leadingSpaces(line) + 2
			for j := i + 1; j < len(lines); j++ {
				if !isBlankOrComment(lines[j]) {
					propIndent = leadingSpaces(lines[j])
					break
				}
			}
			pad := strings.Repeat(" ", propIndent)
			out.WriteString(pad + "paths:\n")
			out.WriteString(pad + "  include:\n")
			for _, p := range relPaths {
				out.WriteString(pad + `    - "` + p + "\"\n")
			}
		}
	}
	return []byte(out.String())
}

type snapshotScanPlan struct {
	fileData       map[string][]byte
	fileFlags      map[string]scopeFlags
	allFlags       scopeFlags
	langFiles      map[string][]string // "python" or "typescript" (includes JS)
	totalLangFiles map[string]int      // pre-dedup file counts per rule language
	refGraphs      map[string]directedGraph
	stagedRules    []stagedRule
	targetedFiles  []string
	scanFiles      []string
	dedup          pathDedup
	totalYAML      int64
}

// pathDedup groups identical snapshot files by content hash. The lexicographically
// first path is the canonical execution path; results fan out to every path in the group.
type pathDedup struct {
	groups          map[string][]string // canonical -> sorted paths (canonical first)
	canonicalByPath map[string]string
}

func newPathDedup() pathDedup {
	return pathDedup{
		groups:          make(map[string][]string),
		canonicalByPath: make(map[string]string),
	}
}

func (d pathDedup) canonicalPath(rel string) string {
	if canonical, ok := d.canonicalByPath[rel]; ok {
		return canonical
	}
	return rel
}

func (d pathDedup) group(rel string) []string {
	canonical := d.canonicalPath(rel)
	if paths, ok := d.groups[canonical]; ok {
		return paths
	}
	return []string{canonical}
}

type stagedRule struct {
	rel             string
	yamlBytes       []byte
	unscopedYAML    []byte
	rawMatched      []string // Files directly matching ruleMatchesBytes (before interfile closure).
	matchedFiles    []string
	hasInterfile    bool
	isCoverageProbe bool
}

type directedGraph struct {
	fwd map[string][]string // A -> B means A imports B
	rev map[string][]string // B -> A means A imports B
}

func canonicalRuleLang(lang string) string {
	if lang == model.LangPython {
		return model.LangPython
	}
	return model.LangTypeScript
}

func parserDialectForPath(rel, lang string) string {
	switch filepath.Ext(rel) {
	case ".tsx":
		return "tsx"
	case ".jsx":
		return "jsx"
	default:
		return lang
	}
}

func buildSnapshotPlan(snap *ingest.Snapshot, interfile bool) (*snapshotScanPlan, error) {
	paths, dataMap, err := loadEmbeddedRules()
	if err != nil {
		return nil, err
	}
	plan := &snapshotScanPlan{
		fileData:       make(map[string][]byte, len(snap.Files)),
		fileFlags:      make(map[string]scopeFlags, len(snap.Files)),
		langFiles:      make(map[string][]string, 2),
		totalLangFiles: make(map[string]int, 2),
		dedup:          newPathDedup(),
	}
	root := snap.Root()
	type contentKey struct {
		dialect string
		sum     [sha256.Size]byte
	}
	fileBytes := make(map[string][]byte, len(snap.Files))
	fileLangs := make(map[string]string, len(snap.Files))
	contentGroups := make(map[contentKey][]string, len(snap.Files))
	addCanonicalFile := func(canonical string, group []string, b []byte, lang string) {
		plan.dedup.groups[canonical] = group
		for _, rel := range group {
			plan.dedup.canonicalByPath[rel] = canonical
		}
		plan.fileData[canonical] = b
		fl := scanScopeFlags(b, lang == model.LangPython)
		plan.fileFlags[canonical] = fl
		plan.allFlags.merge(fl)
		rLang := canonicalRuleLang(lang)
		plan.langFiles[rLang] = append(plan.langFiles[rLang], canonical)
		plan.scanFiles = append(plan.scanFiles, canonical)
	}
	for _, rel := range snap.Files {
		b, err := root.ReadFile(rel)
		if err != nil {
			return nil, err
		}
		lang, ok := ingest.LanguageForPath(rel)
		if !ok {
			plan.fileData[rel] = b
			plan.dedup.groups[rel] = []string{rel}
			plan.dedup.canonicalByPath[rel] = rel
			plan.scanFiles = append(plan.scanFiles, rel)
			continue
		}
		plan.totalLangFiles[canonicalRuleLang(lang)]++
		if interfile {
			// Interfile imports resolve relative to each file's directory, so identical
			// files in different directories must not collapse.
			addCanonicalFile(rel, []string{rel}, b, lang)
			continue
		}
		fileBytes[rel] = b
		fileLangs[rel] = lang
		key := contentKey{dialect: parserDialectForPath(rel, lang), sum: sha256.Sum256(b)}
		contentGroups[key] = append(contentGroups[key], rel)
	}
	for _, rels := range contentGroups {
		slices.Sort(rels)
		canonical := rels[0]
		addCanonicalFile(canonical, rels, fileBytes[canonical], fileLangs[canonical])
	}
	for lang := range plan.langFiles {
		slices.Sort(plan.langFiles[lang])
	}
	slices.Sort(plan.scanFiles)

	// For interfile scans, build a conservative directed import graph per language
	// so isolated sink files (e.g. standalone scripts/) don't pay full-repo interfile cost.
	var refGraphs map[string]directedGraph
	if interfile {
		refGraphs = make(map[string]directedGraph, 2)
		for lang, lfiles := range plan.langFiles {
			if len(lfiles) > 1 {
				refGraphs[lang] = buildDirectedImportGraph(lfiles, plan.fileData, lang == model.LangPython)
			}
		}
	}
	plan.refGraphs = refGraphs

	langFlags := make(map[string]interfileLangFlags, 2)
	if interfile {
		for lang, lfiles := range plan.langFiles {
			var lf interfileLangFlags
			for _, f := range lfiles {
				if !lf.hasSQLKeyword && containsAnySQLKeyword(plan.fileData[f]) {
					lf.hasSQLKeyword = true
				}
				if lang == model.LangTypeScript && !lf.hasPowerShellBinary && hasPowerShellBinaryToken(plan.fileData[f]) {
					lf.hasPowerShellBinary = true
				}
				if lf.hasSQLKeyword && (lang != model.LangTypeScript || lf.hasPowerShellBinary) {
					break
				}
			}
			langFlags[lang] = lf
		}
	}

	targetedSet := make(map[string]bool, len(snap.Files))
	for _, ruleRel := range paths {
		rLang := ruleLang(ruleRel)
		lfiles := plan.langFiles[rLang]
		if len(lfiles) == 0 {
			continue
		}
		var matched []string
		for _, f := range lfiles {
			var ok bool
			if interfile {
				ok = ruleMatchesInterfileFile(ruleRel, plan.fileData[f], langFlags[rLang])
			} else {
				ok = ruleMatchesBytes(ruleRel, plan.fileData[f])
			}
			if ok {
				matched = append(matched, f)
			}
		}
		if len(matched) == 0 {
			continue
		}

		raw := dataMap[ruleRel]
		var scopeFl scopeFlags
		var includeFiles []string
		var unscoped []byte

		totalFiles := max(len(lfiles), plan.totalLangFiles[rLang])
		if interfile {
			g := refGraphs[rLang]
			// A cross-file taint flow into/out of matched sink files can only involve
			// their transitive importers (ancestors) and transitive imports (descendants).
			scope := directedClosure(matched, g)
			for _, f := range scope {
				scopeFl.merge(plan.fileFlags[f])
			}
			pruned := pruneRuleYAML(ruleRel, raw, scopeFl)
			// If none of the sink files have any incoming or outgoing intra-repo imports,
			// cross-file taint cannot reach them; run intrafile only.
			if len(scope) == len(matched) && !hasAnyDirectedEdge(matched, g) {
				pruned = stripInterfileOption(pruned)
			}
			unscoped = pruned
			if len(scope) < totalFiles {
				pruned = injectPathsInclude(pruned, scope)
			}
			includeFiles = scope
			raw = pruned
		} else {
			for _, f := range matched {
				scopeFl.merge(plan.fileFlags[f])
			}
			pruned := pruneRuleYAML(ruleRel, raw, scopeFl)
			unscoped = pruned
			if len(matched) < totalFiles {
				pruned = injectPathsInclude(pruned, matched)
			}
			includeFiles = matched
			raw = pruned
		}

		for _, f := range includeFiles {
			targetedSet[f] = true
		}
		plan.stagedRules = append(plan.stagedRules, stagedRule{
			rel:          ruleRel,
			yamlBytes:    raw,
			unscopedYAML: unscoped,
			rawMatched:   matched,
			matchedFiles: includeFiles,
			hasInterfile: bytes.Contains(raw, []byte("taint_interfile: true")),
		})
		plan.totalYAML += int64(len(raw))
	}

	for f := range targetedSet {
		plan.targetedFiles = append(plan.targetedFiles, f)
	}
	slices.Sort(plan.targetedFiles)
	plan.appendCoverageProbeRules(targetedSet)
	return plan, nil
}

// appendCoverageProbeRules adds a lightweight zero-match coverage probe rule for
// any language that has snapshot files not targeted by any sink rule. This preserves
// Opengrep's full parse-error and engine-skipped coverage accounting across all
// snapshot files while keeping scan overhead negligible (<10 ms).
func (plan *snapshotScanPlan) appendCoverageProbeRules(targetedSet map[string]bool) {
	for _, lang := range []string{model.LangPython, model.LangTypeScript} {
		lfiles := plan.langFiles[lang]
		if len(lfiles) == 0 {
			continue
		}
		var untargeted []string
		for _, f := range lfiles {
			if !targetedSet[f] {
				untargeted = append(untargeted, f)
			}
		}
		if len(untargeted) == 0 {
			continue
		}
		var rel, id, langLine string
		if lang == model.LangPython {
			rel = "python/_coverage_probe.yaml"
			id = "telltale-coverage-probe-py"
			langLine = "[python]"
		} else {
			rel = "typescript/_coverage_probe.yaml"
			id = "telltale-coverage-probe-ts"
			langLine = "[typescript, javascript]"
		}
		base := []byte("rules:\n  - id: " + id + "\n    languages: " + langLine + "\n    severity: INFO\n    message: coverage probe\n    pattern-regex: \"(?!)\"\n")
		scoped := base
		if len(untargeted) < max(len(lfiles), plan.totalLangFiles[lang]) {
			scoped = injectPathsInclude(base, untargeted)
		}
		plan.stagedRules = append(plan.stagedRules, stagedRule{
			rel:             rel,
			yamlBytes:       scoped,
			unscopedYAML:    base,
			matchedFiles:    untargeted,
			isCoverageProbe: true,
		})
	}
}

// extractTSImportSpecs parses quoted module specifiers from import/export/require
// statements, including multi-line require()/import() calls, bare/scoped aliases,
// and "."/".." relative specifiers.
func extractTSImportSpecs(src []byte) (relSpecs []string, aliasSpecs []string) {
	lines := bytes.Split(src, []byte("\n"))
	pendingCall := false
	for _, line := range lines {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 || bytes.HasPrefix(trimmed, []byte("//")) || bytes.HasPrefix(trimmed, []byte("*")) {
			continue
		}
		hasKeyword := containsAny(trimmed, "import", "require(", "from\"", "from'", "from ", "export ")
		if !hasKeyword && !pendingCall {
			continue
		}
		// Strip trailing single-line comment outside quotes when scanning specifiers.
		foundQuote := false
		for i := 0; i < len(trimmed); i++ {
			if trimmed[i] == '/' && i+1 < len(trimmed) && trimmed[i+1] == '/' {
				break
			}
			if trimmed[i] == '/' && i+1 < len(trimmed) && trimmed[i+1] == '*' {
				if end := bytes.Index(trimmed[i+2:], []byte("*/")); end >= 0 {
					i = i + 2 + end + 1
					continue
				}
				break
			}
			q := trimmed[i]
			if q != '"' && q != '\'' {
				continue
			}
			end := bytes.IndexByte(trimmed[i+1:], q)
			if end < 0 {
				break
			}
			foundQuote = true
			spec := string(trimmed[i+1 : i+1+end])
			i = i + 1 + end
			switch {
			case spec == "." || spec == ".." || strings.HasPrefix(spec, "./") || strings.HasPrefix(spec, "../"):
				relSpecs = append(relSpecs, spec)
			case spec != "" && !strings.HasPrefix(spec, "node:"):
				aliasSpecs = append(aliasSpecs, spec)
			}
		}
		// Track multi-line `require(\n "./foo"\n)` / `import(\n "./foo"\n)` / `from\n "./foo"`.
		pendingCall = !foundQuote && (bytes.HasSuffix(trimmed, []byte("require(")) ||
			bytes.HasSuffix(trimmed, []byte("import(")) ||
			bytes.HasSuffix(trimmed, []byte("from")))
	}
	return relSpecs, aliasSpecs
}

func resolveTSRelativeSpec(fromFile, spec string, fileSet map[string]bool) string {
	dir := path.Dir(fromFile)
	joined := path.Clean(path.Join(dir, spec))
	if fileSet[joined] {
		return joined
	}
	// TS ESM extension remapping (.js -> .ts/.tsx/.js/.jsx, .mjs -> .mts/.mjs, .cjs -> .cts/.cjs)
	ext := filepath.Ext(joined)
	base := strings.TrimSuffix(joined, ext)
	var probes []string
	switch ext {
	case ".js":
		probes = []string{base + ".ts", base + ".tsx", base + ".js", base + ".jsx"}
	case ".mjs":
		probes = []string{base + ".mts", base + ".mjs"}
	case ".cjs":
		probes = []string{base + ".cts", base + ".cjs"}
	case "":
		probes = []string{
			joined + ".ts", joined + ".tsx", joined + ".js", joined + ".jsx",
			joined + ".mts", joined + ".mjs", joined + ".cts", joined + ".cjs",
			joined + "/index.ts", joined + "/index.tsx", joined + "/index.js", joined + "/index.jsx",
		}
	}
	for _, p := range probes {
		if fileSet[p] {
			return p
		}
	}
	return ""
}

// buildDirectedImportGraph constructs a conservative directed module import graph
// (A -> B when A imports B). For TS/JS, relative specifiers are resolved exactly
// against the snapshot manifest to avoid false hub edges on common names like "src" or "index".
func buildDirectedImportGraph(files []string, data map[string][]byte, isPython bool) directedGraph {
	g := directedGraph{
		fwd: make(map[string][]string, len(files)),
		rev: make(map[string][]string, len(files)),
	}
	addEdge := func(a, b string) {
		if a == b || slices.Contains(g.fwd[a], b) {
			return
		}
		g.fwd[a] = append(g.fwd[a], b)
		g.rev[b] = append(g.rev[b], a)
	}

	if !isPython {
		fileSet := make(map[string]bool, len(files))
		stems := make([]string, len(files))
		for i, rel := range files {
			fileSet[rel] = true
			base := path.Base(rel)
			stem := strings.TrimSuffix(base, filepath.Ext(base))
			if stem == "index" {
				if dir := path.Dir(rel); dir != "." && dir != "" {
					stem = path.Base(dir)
				}
			}
			stems[i] = stem
		}
		for _, a := range files {
			relSpecs, aliasSpecs := extractTSImportSpecs(data[a])
			for _, spec := range relSpecs {
				if target := resolveTSRelativeSpec(a, spec, fileSet); target != "" {
					addEdge(a, target)
				}
			}
			if len(aliasSpecs) > 0 {
				aliasBytes := []byte(strings.Join(aliasSpecs, "\n"))
				for j, b := range files {
					if a == b {
						continue
					}
					if stem := stems[j]; len(stem) >= 1 && containsWord(aliasBytes, stem) {
						addEdge(a, b)
					}
				}
			}
		}
		return g
	}

	// Python: scan import/from statements (including multi-line parenthesized imports)
	// and match intra-repo module stems plus same-package/parent __init__.py files.
	fileSet := make(map[string]bool, len(files))
	for _, rel := range files {
		fileSet[rel] = true
	}
	impRefs := make([][]byte, len(files))
	stems := make([]string, len(files))
	for i, rel := range files {
		var buf bytes.Buffer
		src := data[rel]
		inMulti := false
		for len(src) > 0 {
			nl := bytes.IndexByte(src, '\n')
			var line []byte
			if nl < 0 {
				line = src
				src = nil
			} else {
				line = src[:nl]
				src = src[nl+1:]
			}
			trimmed := bytes.TrimSpace(line)
			if inMulti {
				buf.Write(trimmed)
				buf.WriteByte('\n')
				if bytes.Contains(trimmed, []byte(")")) {
					inMulti = false
				}
				continue
			}
			if bytes.HasPrefix(trimmed, []byte("import ")) || bytes.HasPrefix(trimmed, []byte("from ")) {
				buf.Write(trimmed)
				buf.WriteByte('\n')
				if bytes.Contains(trimmed, []byte("(")) && !bytes.Contains(trimmed, []byte(")")) {
					inMulti = true
				}
				// Relative `from .` / `from ..` may import symbols re-exported by package __init__.py.
				if bytes.HasPrefix(trimmed, []byte("from .")) {
					dots := 0
					for k := len("from "); k < len(trimmed) && trimmed[k] == '.'; k++ {
						dots++
					}
					dir := path.Dir(rel)
					for d := 1; d < dots && dir != "." && dir != ""; d++ {
						dir = path.Dir(dir)
					}
					initRel := "__init__.py"
					if dir != "." && dir != "" {
						initRel = path.Join(dir, "__init__.py")
					}
					if fileSet[initRel] {
						addEdge(rel, initRel)
					}
				}
			}
		}
		impRefs[i] = buf.Bytes()
		base := path.Base(rel)
		stem := strings.TrimSuffix(base, filepath.Ext(base))
		if stem == "__init__" {
			if dir := path.Dir(rel); dir != "." && dir != "" {
				stem = path.Base(dir)
			}
		}
		stems[i] = stem
	}
	for i, a := range files {
		if len(impRefs[i]) == 0 {
			continue
		}
		for j, b := range files {
			if i == j {
				continue
			}
			stem := stems[j]
			if len(stem) <= 1 || containsWord(impRefs[i], stem) {
				addEdge(a, b)
			}
		}
	}
	return g
}

func hasAnyDirectedEdge(seeds []string, g directedGraph) bool {
	for _, s := range seeds {
		if len(g.fwd[s]) > 0 || len(g.rev[s]) > 0 {
			return true
		}
	}
	return false
}

// directedClosure returns the weakly-connected component of seeds in g
// (following both incoming and outgoing import edges) so sibling dependency-injection
// modules wired through a shared entrypoint are always kept together.
func directedClosure(seeds []string, g directedGraph) []string {
	if len(g.fwd) == 0 && len(g.rev) == 0 {
		out := slices.Clone(seeds)
		slices.Sort(out)
		return out
	}
	visited := make(map[string]bool, len(seeds))
	q := make([]string, 0, len(seeds))
	for _, s := range seeds {
		if !visited[s] {
			visited[s] = true
			q = append(q, s)
		}
	}
	for head := 0; head < len(q); head++ {
		cur := q[head]
		for _, nxt := range g.rev[cur] {
			if !visited[nxt] {
				visited[nxt] = true
				q = append(q, nxt)
			}
		}
		for _, nxt := range g.fwd[cur] {
			if !visited[nxt] {
				visited[nxt] = true
				q = append(q, nxt)
			}
		}
	}
	out := make([]string, 0, len(visited))
	for f := range visited {
		out = append(out, f)
	}
	slices.Sort(out)
	return out
}

// findKeyBlockEnd returns the exclusive end line index of a YAML mapping key's value
// block starting at start (indent keyIndent). Unlike list items, sequence entries (`- ...`)
// belonging to a mapping key may sit at keyIndent itself.
func findKeyBlockEnd(lines []string, start, keyIndent int) int {
	j := start + 1
	for j < len(lines) {
		if isBlankOrComment(lines[j]) {
			j++
			continue
		}
		ind := leadingSpaces(lines[j])
		if ind < keyIndent {
			break
		}
		if ind == keyIndent && !strings.HasPrefix(strings.TrimSpace(lines[j]), "- ") {
			break
		}
		j++
	}
	return j
}

// buildSinkProbeYAML converts a taint rule YAML file into a pure search-mode
// sink-existence probe (zero sources, zero sanitizers, zero dataflow graph).
// Returns (probeYAML, ruleIDs, ok). Non-taint rules, env_leak.yaml, and
// cmd_powershell_taint.yaml (whose $BIN/$FLAG constants can live in another module)
// return ok=false.
func buildSinkProbeYAML(ruleRel string, prunedYAML []byte, matchedFiles []string) ([]byte, []string, bool) {
	if strings.HasSuffix(ruleRel, "/env_leak.yaml") || strings.HasSuffix(ruleRel, "/return_secret_taint.yaml") || ruleRel == "typescript/cmd_powershell_taint.yaml" {
		return nil, nil, false
	}
	if !bytes.Contains(prunedYAML, []byte("taint_interfile: true")) {
		return nil, nil, false
	}
	lines := strings.Split(string(prunedYAML), "\n")
	var out strings.Builder
	out.WriteString("rules:\n")
	var ids []string

	i := 0
	for i < len(lines) {
		trimmed := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(trimmed, "- id:") {
			i++
			continue
		}
		ruleIndent := leadingSpaces(lines[i])
		ruleEnd := findBlockEnd(lines, i, ruleIndent)
		ruleLines := lines[i:ruleEnd]
		i = ruleEnd

		rawID := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "- id:")), `"'`)
		if rawID == "" || envExposureRuleIDs[rawID] || secretReturnRuleIDs[rawID] {
			continue
		}

		// Extract languages block and sinks / pattern-sinks block from ruleLines.
		var langBlock []string
		var sinkHeader string
		var sinkLines []string
		for k := 1; k < len(ruleLines); k++ {
			t := strings.TrimSpace(ruleLines[k])
			ind := leadingSpaces(ruleLines[k])
			if strings.HasPrefix(t, "languages:") {
				end := findKeyBlockEnd(ruleLines, k, ind)
				langBlock = ruleLines[k:end]
				k = end - 1
				continue
			}
			if t == "sinks:" || t == "pattern-sinks:" {
				end := findKeyBlockEnd(ruleLines, k, ind)
				sinkHeader = t
				sinkLines = ruleLines[k+1 : end]
				k = end - 1
				continue
			}
		}
		if sinkHeader == "" || len(sinkLines) == 0 || len(langBlock) == 0 {
			continue
		}

		// Determine item indent of sinkLines before emitting the rule header.
		firstNonBlank := 0
		for firstNonBlank < len(sinkLines) && isBlankOrComment(sinkLines[firstNonBlank]) {
			firstNonBlank++
		}
		if firstNonBlank >= len(sinkLines) {
			continue
		}

		ids = append(ids, rawID)
		out.WriteString("- id: " + rawID + "\n")
		// Emit languages normalized to indent 2.
		langBase := leadingSpaces(langBlock[0])
		for _, ll := range langBlock {
			if strings.TrimSpace(ll) == "" {
				continue
			}
			out.WriteString(reindentLine(ll, langBase, 2))
			out.WriteByte('\n')
		}
		out.WriteString("  severity: INFO\n")
		out.WriteString("  message: sink probe\n")
		if safeForPathsInclude(matchedFiles) {
			out.WriteString("  paths:\n    include:\n")
			for _, f := range matchedFiles {
				out.WriteString(`      - "` + f + "\"\n")
			}
		}

		sinkItemIndent := leadingSpaces(sinkLines[firstNonBlank])
		cleaned := stripTaintOnlyItemKeys(sinkLines[firstNonBlank:], sinkItemIndent)

		if sinkHeader == "sinks:" {
			out.WriteString("  match:\n    any:\n")
			for _, sl := range cleaned {
				if strings.TrimSpace(sl) == "" {
					out.WriteByte('\n')
					continue
				}
				out.WriteString(reindentLine(sl, sinkItemIndent, 4))
				out.WriteByte('\n')
			}
		} else {
			out.WriteString("  pattern-either:\n")
			for _, sl := range cleaned {
				if strings.TrimSpace(sl) == "" {
					out.WriteByte('\n')
					continue
				}
				out.WriteString(reindentLine(sl, sinkItemIndent, 4))
				out.WriteByte('\n')
			}
		}
	}

	if len(ids) == 0 {
		return nil, nil, false
	}
	return []byte(out.String()), ids, true
}

func reindentLine(line string, oldBase, newBase int) string {
	ind := leadingSpaces(line)
	rel := max(0, ind-oldBase)
	return strings.Repeat(" ", newBase+rel) + line[ind:]
}

// stripTaintOnlyItemKeys removes taint-specific keys (`requires:`, `exact:`, `by-side-effect:`)
// that appear as direct properties of sink list items (at indent itemIndent+2).
func stripTaintOnlyItemKeys(lines []string, itemIndent int) []string {
	out := make([]string, 0, len(lines))
	propIndent := itemIndent + 2
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		ind := leadingSpaces(lines[i])
		if ind == propIndent && (strings.HasPrefix(trimmed, "requires:") ||
			strings.HasPrefix(trimmed, "exact:") ||
			strings.HasPrefix(trimmed, "by-side-effect:")) {
			end := findBlockEnd(lines, i, ind)
			i = end - 1
			continue
		}
		out = append(out, lines[i])
	}
	return out
}

// applyInterfileProbeResults narrows plan.stagedRules using real AST sink files discovered
// by the fast search-mode sink probe. Any probed rule with zero sink hits across the snapshot
// is dropped; surviving rules recompute their directed import closure from only the real sink files.
func (plan *snapshotScanPlan) applyInterfileProbeResults(probedRel map[string]bool, hitsByRel map[string][]string) {
	kept := make([]stagedRule, 0, len(plan.stagedRules))
	targetedSet := make(map[string]bool, len(plan.targetedFiles))
	var totalYAML int64

	_, dataMap, err := loadEmbeddedRules()
	if err != nil {
		return
	}

	for _, sr := range plan.stagedRules {
		if sr.isCoverageProbe {
			continue
		}
		if !probedRel[sr.rel] {
			kept = append(kept, sr)
			for _, f := range sr.matchedFiles {
				targetedSet[f] = true
			}
			totalYAML += int64(len(sr.yamlBytes))
			continue
		}
		sinkFiles := hitsByRel[sr.rel]
		if len(sinkFiles) == 0 {
			continue // Soundly proven zero AST sinks anywhere in snapshot.
		}
		slices.Sort(sinkFiles)
		sinkFiles = slices.Compact(sinkFiles)

		rLang := ruleLang(sr.rel)
		lfiles := plan.langFiles[rLang]
		g := plan.refGraphs[rLang]
		scope := directedClosure(sinkFiles, g)

		var scopeFl scopeFlags
		for _, f := range scope {
			scopeFl.merge(plan.fileFlags[f])
		}
		pruned := pruneRuleYAML(sr.rel, dataMap[sr.rel], scopeFl)
		if len(scope) == len(sinkFiles) && !hasAnyDirectedEdge(sinkFiles, g) {
			pruned = stripInterfileOption(pruned)
		}
		unscoped := pruned
		if len(scope) < max(len(lfiles), plan.totalLangFiles[rLang]) {
			pruned = injectPathsInclude(pruned, scope)
		}
		for _, f := range scope {
			targetedSet[f] = true
		}
		kept = append(kept, stagedRule{
			rel:          sr.rel,
			yamlBytes:    pruned,
			unscopedYAML: unscoped,
			rawMatched:   sinkFiles,
			matchedFiles: scope,
			hasInterfile: bytes.Contains(pruned, []byte("taint_interfile: true")),
		})
		totalYAML += int64(len(pruned))
	}

	plan.stagedRules = kept
	plan.totalYAML = totalYAML
	plan.targetedFiles = plan.targetedFiles[:0]
	for f := range targetedSet {
		plan.targetedFiles = append(plan.targetedFiles, f)
	}
	slices.Sort(plan.targetedFiles)
	plan.appendCoverageProbeRules(targetedSet)
}
