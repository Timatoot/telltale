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

var contractAppleScriptMutating = []string{
	"do shell script", "set ", "delete ", "remove ", "make ", "save ", "write ",
	"quit", "close ", "keystroke", "click", "open ",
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
	lower := strings.ToLower(script)
	if !strings.Contains(lower, "get ") {
		return false
	}
	for _, keyword := range contractAppleScriptMutating {
		if strings.Contains(lower, keyword) {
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
	// Null-muxer media probe.
	if binary == "ffmpeg" {
		var literals []string
		for _, elem := range elems {
			if elem.IsLiteral {
				literals = append(literals, elem.Literal)
			}
		}
		if len(literals) >= 3 {
			tail := literals[len(literals)-3:]
			if tail[0] == "-f" && tail[1] == "null" && tail[2] == "-" {
				return true
			}
		}
	}
	if binary == "ffprobe" {
		return true
	}
	// Read-only subcommand query: the last literal token after the binary must
	// be a strict read-only verb.
	var after []string
	for _, elem := range elems[1:] {
		if elem.IsLiteral {
			after = append(after, elem.Literal)
		}
	}
	if len(after) > 0 && contractReadOnlyVerbs[after[len(after)-1]] {
		return true
	}
	return false
}
