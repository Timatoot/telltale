package facts

import "strings"

// ContractArgvElement is one structurally extracted argv entry. A non-literal
// entry is a dynamic expression placeholder, never an inferred value.
type ContractArgvElement struct {
	Literal   string
	IsLiteral bool
}

var contractDeniedBinaries = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "fish": true,
	"cmd": true, "cmd.exe": true, "powershell": true, "pwsh": true,
	"python": true, "python3": true, "node": true, "deno": true, "bun": true,
	"perl": true, "ruby": true, "php": true, "lua": true,
	"rm": true, "rmdir": true, "mv": true, "cp": true, "dd": true, "shred": true,
	"mkfs": true, "chmod": true, "chown": true, "truncate": true, "tee": true,
	"ln": true, "touch": true, "mkdir": true, "kill": true, "pkill": true,
	"curl": true, "wget": true, "tar": true, "unzip": true, "git": true,
	"rsync": true, "ssh": true, "scp": true, "find": true,
}

var contractMutatingFlags = map[string]bool{
	"-o": true, "--output": true, "--out": true, "-w": true,
	"--write": true, "--in-place": true, "--delete": true, "--remove": true,
	"--force": true, "--exec": true, ">": true, ">>": true,
}

var contractVersionTokens = map[string]bool{
	"--version": true, "-V": true, "--help": true, "-h": true, "version": true, "help": true,
}

var contractReadOnlyVerbs = map[string]bool{
	"list": true, "get": true, "show": true, "status": true, "info": true,
	"describe": true, "search": true, "query": true, "inspect": true,
	"version": true, "help": true, "check": true, "ls": true, "cat": true, "stat": true,
}

var contractMutatingVerbs = map[string]bool{
	"delete": true, "remove": true, "rm": true, "destroy": true, "write": true,
	"set": true, "create": true, "update": true, "put": true, "post": true,
	"patch": true, "apply": true, "run": true, "exec": true, "eval": true,
	"install": true, "uninstall": true, "drop": true, "reset": true, "clear": true,
	"purge": true, "truncate": true, "format": true, "init": true, "push": true,
	"commit": true, "merge": true, "deploy": true, "edit": true, "modify": true,
	"add": true,
}

var contractAppleScriptMutating = []string{
	"do shell script", "set ", "delete ", "remove ", "make ", "save ", "write ",
	"quit", "close ", "keystroke", "click", "open ", "do script", "run script",
	"key code", "store script",
}

func contractBinaryBase(literal string) string {
	if i := strings.LastIndexAny(literal, "/\\"); i >= 0 {
		literal = literal[i+1:]
	}
	return strings.ToLower(literal)
}

func contractMutatingFlag(literal string) bool {
	if contractMutatingFlags[literal] {
		return true
	}
	for _, prefix := range []string{"--output=", "--out=", "--write=", "--in-place="} {
		if strings.HasPrefix(literal, prefix) {
			return true
		}
	}
	return false
}

// ContractAppleScriptReadOnly proves a compile-time AppleScript literal is a
// read-only query and carries none of the closed mutating keywords.
func ContractAppleScriptReadOnly(script string) bool {
	norm := strings.Join(strings.Fields(strings.ToLower(script)), " ")
	if !strings.Contains(norm, "get ") {
		return false
	}
	for _, keyword := range contractAppleScriptMutating {
		if strings.Contains(norm, keyword) {
			return false
		}
	}
	return true
}

// ContractStringLocalPath proves a string literal is not an http(s) URL.
func ContractStringLocalPath(literal string) bool {
	lower := strings.ToLower(literal)
	return !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://")
}

// ContractSafeTempSegment proves a literal path segment cannot escape its base
// or introduce a separator.
func ContractSafeTempSegment(literal string) bool {
	return !strings.Contains(literal, "..") &&
		!strings.ContainsAny(literal, "/\\")
}

// ContractArgvReadOnly applies the closed structural read-only argv rules to a
// literal/dynamic argv list extracted directly from the AST.
func ContractArgvReadOnly(elems []ContractArgvElement) bool {
	if len(elems) == 0 || !elems[0].IsLiteral || elems[0].Literal == "" {
		return false
	}
	for _, elem := range elems {
		if elem.IsLiteral && contractMutatingFlag(elem.Literal) {
			return false
		}
	}
	binary := contractBinaryBase(elems[0].Literal)
	if contractDeniedBinaries[binary] {
		return false
	}
	// Read-only literal AppleScript IPC query.
	if len(elems) == 3 && elems[0].Literal == "osascript" &&
		elems[1].IsLiteral && elems[1].Literal == "-e" &&
		elems[2].IsLiteral && ContractAppleScriptReadOnly(elems[2].Literal) {
		return true
	}
	// Version/help probe: all elements literal.
	allLiteral := true
	for _, elem := range elems {
		if !elem.IsLiteral {
			allLiteral = false
			break
		}
	}
	if allLiteral && len(elems) >= 2 {
		for _, elem := range elems[1:] {
			if contractVersionTokens[elem.Literal] {
				return true
			}
		}
	}
	// Null-muxer media probe: the final three argv elements themselves must be
	// the literal "-f null -" output sink, with nothing after them.
	if binary == "ffmpeg" && len(elems) >= 4 {
		n := len(elems)
		if elems[n-3].IsLiteral && elems[n-2].IsLiteral && elems[n-1].IsLiteral &&
			elems[n-3].Literal == "-f" && elems[n-2].Literal == "null" && elems[n-1].Literal == "-" {
			return true
		}
	}
	if binary == "ffprobe" {
		return true
	}
	// Read-only subcommand query: scan the contiguous leading non-flag literal
	// tokens immediately after argv[0]. A dynamic token or flag ends the prefix.
	// Any mutating verb in that prefix rejects, and the last prefix token must
	// be a strict read-only verb.
	var leading []string
	blocked := false
	for _, elem := range elems[1:] {
		if !elem.IsLiteral || strings.HasPrefix(elem.Literal, "-") {
			break
		}
		if contractMutatingVerbs[elem.Literal] {
			blocked = true
		}
		leading = append(leading, elem.Literal)
	}
	if !blocked && len(leading) > 0 && contractReadOnlyVerbs[leading[len(leading)-1]] {
		return true
	}
	return false
}
