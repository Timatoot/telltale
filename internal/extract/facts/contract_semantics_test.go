package facts

import "testing"

func argvLiterals(values ...string) []ContractArgvElement {
	out := make([]ContractArgvElement, 0, len(values))
	for _, v := range values {
		out = append(out, ContractArgvElement{Literal: v, IsLiteral: true})
	}
	return out
}

func TestContractArgvBoundaryCases(t *testing.T) {
	for _, tc := range []struct {
		name  string
		elems []ContractArgvElement
		want  bool
	}{
		{"root ffprobe path", argvLiterals("/ffprobe", "-version"), true},
		{"windows ffprobe path", argvLiterals(`C:\tools\ffprobe`, "-version"), true},
		{"ffmpeg exact four tokens null sink", argvLiterals("ffmpeg", "-f", "null", "-"), true},
		{"non-ffmpeg null sink tokens rejected", argvLiterals("demo-cli", "-f", "null", "-"), false},
		{"osascript extra argument rejected", argvLiterals("osascript", "-e", `tell app "X" to get name`, "extra"), false},
		{"osascript flag on other binary rejected", argvLiterals("demo-cli", "-e", `tell app "X" to get name`), false},
		{"dynamic argv with version token rejected", []ContractArgvElement{{Literal: "demo-cli", IsLiteral: true}, {}, {Literal: "--version", IsLiteral: true}}, false},
		{"ffmpeg nonliteral output flag rejected", []ContractArgvElement{{Literal: "ffmpeg", IsLiteral: false}, {Literal: "-f", IsLiteral: false}, {Literal: "null", IsLiteral: true}, {Literal: "-", IsLiteral: true}}, false},
		{"ffmpeg wrong null token rejected", argvLiterals("ffmpeg", "-f", "other", "-"), false},
		{"ffmpeg wrong output sink flag rejected", argvLiterals("ffmpeg", "-i", "null", "-"), false},
	} {
		if got := ContractArgvReadOnly(tc.elems); got != tc.want {
			t.Errorf("%s: ContractArgvReadOnly = %v, want %v", tc.name, got, tc.want)
		}
	}
	// Leading slash in binary path exercises index zero plus slicing.
	if !ContractArgvReadOnly(argvLiterals("/ffprobe", "-show_format")) {
		t.Fatal("root-path ffprobe should be read-only")
	}
}
