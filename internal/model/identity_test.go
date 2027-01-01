package model

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"testing"
)

func TestToolIDs(t *testing.T) {
	name := "lookup"
	registrations := []Registration{
		{"pkg/a.py", &name, 300}, {"b.py", nil, 500},
		{"pkg/a.py", nil, 70}, {"pkg/a.py", &name, 20},
		{"b.py", &name, 100}, {"pkg/a.py", nil, 40},
		{"pkg/a.py", &name, 80},
	}
	want := []string{"py:pkg/a.py:lookup#3", "py:b.py:?1", "py:pkg/a.py:?2",
		"py:pkg/a.py:lookup", "py:b.py:lookup", "py:pkg/a.py:?1", "py:pkg/a.py:lookup#2"}
	if got := ToolIDs(registrations); !slices.Equal(got, want) {
		t.Fatalf("IDs %q, want %q", got, want)
	}
	if got := LiveToolID(name); got != "live:lookup" {
		t.Fatal(got)
	}
}

func TestToolIDForLanguage(t *testing.T) {
	name := "lookup"
	for _, tc := range []struct{ lang, path, prefix string }{
		{LangPython, "pkg/a.py", "py:"},
		{"py", "pkg/a.py", "py:"},
		{LangTypeScript, "pkg/a.tsx", "ts:"},
		{"ts", "pkg/a.tsx", "ts:"},
		{LangJavaScript, "pkg/a.jsx", "js:"},
		{"js", "pkg/a.jsx", "js:"},
	} {
		for _, reg := range []struct {
			name    *string
			ordinal int
			suffix  string
		}{{&name, 1, "lookup"}, {&name, 2, "lookup#2"}, {nil, 3, "?3"}} {
			want := tc.prefix + tc.path + ":" + reg.suffix
			if got := ToolIDForLanguage(tc.lang, tc.path, reg.name, reg.ordinal); got != want {
				t.Errorf("tool ID = %q, want %q", got, want)
			}
			if got := ResourceIDForLanguage(tc.lang, tc.path, reg.name, reg.ordinal); got != "res:"+want {
				t.Errorf("resource ID = %q, want res:%s", got, want)
			}
			if got := TransportIDForLanguage(tc.lang, tc.path, "sse", reg.ordinal); got != fmt.Sprintf("transport:%s%s:sse#%d", tc.prefix, tc.path, reg.ordinal) {
				t.Errorf("unexpected transport ID %q", got)
			}
		}
	}
	for _, unknown := range []string{"", "go"} {
		if got := ToolIDForLanguage(unknown, "pkg/a.go", &name, 1); got != "" {
			t.Errorf("ToolIDForLanguage(%q) = %q, want empty", unknown, got)
		}
		if ResourceIDForLanguage(unknown, "a.go", nil, 1) != "" || TransportIDForLanguage(unknown, "a.go", "sse", 1) != "" {
			t.Errorf("generated surface ID for unknown language %q", unknown)
		}
	}
	const uri = "file://{+path}"
	if got := LiveResourceID(uri); got != "live-res:"+uri {
		t.Fatal(got)
	}
	if got := ResourceIDForLanguage("ts", "index.ts", new(uri), 2); got != "res:ts:index.ts:file://{+path}#2" {
		t.Fatal(got)
	}
}

func TestPromptAndInstructionIDs(t *testing.T) {
	name := "summary"
	for _, tc := range []struct{ lang, path, prefix string }{
		{LangPython, "pkg/a.py", "py:"},
		{"py", "pkg/a.py", "py:"},
		{LangTypeScript, "pkg/a.tsx", "ts:"},
		{"ts", "pkg/a.tsx", "ts:"},
		{LangJavaScript, "pkg/a.jsx", "js:"},
		{"js", "pkg/a.jsx", "js:"},
	} {
		for _, reg := range []struct {
			name    *string
			ordinal int
			suffix  string
		}{{&name, 1, "summary"}, {&name, 2, "summary#2"}, {nil, 3, "?3"}} {
			wantPrompt := "prompt:" + tc.prefix + tc.path + ":" + reg.suffix
			if got := PromptIDForLanguage(tc.lang, tc.path, reg.name, reg.ordinal); got != wantPrompt {
				t.Errorf("prompt ID = %q, want %q", got, wantPrompt)
			}
			wantInstruction := fmt.Sprintf("instr:%s%s#%d", tc.prefix, tc.path, reg.ordinal)
			if got := InstructionIDForLanguage(tc.lang, tc.path, reg.ordinal); got != wantInstruction {
				t.Errorf("instruction ID = %q, want %q", got, wantInstruction)
			}
		}
	}
	if got := LivePromptID(name); got != "live-prompt:"+name {
		t.Fatalf("LivePromptID = %q", got)
	}
	for _, unknown := range []string{"", "go"} {
		if got := PromptIDForLanguage(unknown, "pkg/a.go", &name, 1); got != "" {
			t.Errorf("PromptIDForLanguage(%q) = %q, want empty", unknown, got)
		}
		if got := InstructionIDForLanguage(unknown, "pkg/a.go", 1); got != "" {
			t.Errorf("InstructionIDForLanguage(%q) = %q, want empty", unknown, got)
		}
	}
	const path = "src/a%3A:b.ts"
	if got := PromptIDForLanguage("ts", path, new("brief"), 1); got != "prompt:ts:src/a%253A%3Ab.ts:brief" {
		t.Fatalf("escaped prompt ID = %q", got)
	}
	if got := PromptIDForLanguage("ts", path, new("brief"), 2); got != "prompt:ts:src/a%253A%3Ab.ts:brief#2" {
		t.Fatalf("duplicate prompt ID = %q", got)
	}
	if got := InstructionIDForLanguage("ts", path, 2); got != "instr:ts:src/a%253A%3Ab.ts#2" {
		t.Fatalf("escaped instruction ID = %q", got)
	}
}

func TestSurfaceIDPathEscapes(t *testing.T) {
	const path = "src/a%3A:b.ts"
	const uri = "file://{+path}/a%3Ab"
	for _, tc := range []struct{ got, want string }{
		{ResourceIDForLanguage("ts", path, new(uri), 1), "res:ts:src/a%253A%3Ab.ts:" + uri},
		{TransportIDForLanguage("ts", path, "sse", 1), "transport:ts:src/a%253A%3Ab.ts:sse#1"},
		{ToolIDForLanguage("ts", path, new(uri), 1), "ts:" + path + ":" + uri},
	} {
		if tc.got != tc.want {
			t.Errorf("ID = %q, want %q", tc.got, tc.want)
		}
	}
}

// TestFrozenTaintSinkFingerprints locks down the v1 Python and v2 TS/JS
// fingerprint digests so schema upgrades never silently alter finding identities.
func TestFrozenTaintSinkFingerprints(t *testing.T) {
	for _, tc := range []struct{ path, callee, digest string }{
		{"server.py", "open", "78ee92818330db3dbf4190f879aca39e76a8779f0973db03cc4428863167d4ae"},
		{"server.ts", "fs.readFile", "b7db9182f80116ae8a6f475fc25fcaeffcdbc30b848ffc52ea8673684aa614fb"},
		{"server.js", "fs.readFileSync", "7e9df35b636a14789021528d73a7ab53f7c0c6d0697012ace1fd463eb86d53e6"},
	} {
		for _, fingerprint := range []func(string, string, string, string, string, int) string{FSFingerprint, TaintSinkFingerprint} {
			if got := fingerprint("FS-PATH-TRAVERSAL", tc.path, "read", "path", tc.callee, 1); got != tc.digest {
				t.Errorf("%s fingerprint = %s, want %s", tc.path, got, tc.digest)
			}
		}
	}
}

func TestFingerprintWireFormat(t *testing.T) {
	hash := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
	for _, tc := range []struct{ got, preimage string }{
		{Fingerprint("rule", "pkg/x.py", "tool", "anchor"), "rule\x00pkg/x.py\x00tool\x00anchor"},
		{PoisonFingerprint("P", "pkg/x.py", "tool", "description", "U+202E"), "P\x00pkg/x.py\x00tool\x00description\x00U+202E"},
		{PromptPoisonFingerprint("P", "pkg/x.py", "prompt:py:pkg/x.py:summary", "description", "U+202E"), "P\x00pkg/x.py\x00prompt:py:pkg/x.py:summary\x00description\x00U+202E"},
		{InstructionPoisonFingerprint("P", "pkg/x.py", "instr:py:pkg/x.py#1", "U+202E"), "P\x00pkg/x.py\x00instr:py:pkg/x.py#1\x00instructions\x00U+202E"},
		{LivePoisonFingerprint("P", "tool", "name", "text"), "P\x00<runtime>\x00tool\x00live:name\x00" + hash("text")},
		{ContractFingerprint("C", "x.py", "tool", "readOnlyHint", "write", "Path.touch", 1), "C\x00x.py\x00tool\x00readOnlyHint\x00write\x00Path.touch\x001"},
		{FSFingerprint("F", "x.py", "tool", "file", "open", 2), "F\x00x.py\x00tool\x00file\x00open\x002"},
		{TransportFingerprint("T", "index.ts", "sse", "cors=*", 1), "T\x00index.ts\x00sse\x00sse\x00cors=*\x001"},
		{OAuthFingerprint("TRANSPORT-OAUTH-OPEN-REDIRECT", "auth.ts", "redirect_uri", 1), "TRANSPORT-OAUTH-OPEN-REDIRECT\x00auth.ts\x00oauth\x00oauth\x00redirect_uri\x001"},
	} {
		if tc.got != hash(tc.preimage) {
			t.Errorf("fingerprint %q, want hash of %q", tc.got, tc.preimage)
		}
	}
}

func TestDistinctAnchorsDoNotCollide(t *testing.T) {
	got := []string{
		PoisonFingerprint("P", "p.py", "tool", "description", "phrase"),
		PoisonFingerprint("P", "p.py", "tool", "name", "phrase"),
		PoisonFingerprint("P", "p.py", "tool", "name", "changed"),
		PromptPoisonFingerprint("P", "p.py", "prompt:py:p.py:x", "description", "phrase"),
		PromptPoisonFingerprint("P", "p.py", "prompt:py:p.py:x", "name", "phrase"),
		PromptPoisonFingerprint("P", "p.py", "prompt:py:p.py:y", "description", "phrase"),
		InstructionPoisonFingerprint("P", "p.py", "instr:py:p.py#1", "phrase"),
		InstructionPoisonFingerprint("P", "p.py", "instr:py:p.py#2", "phrase"),
		InstructionPoisonFingerprint("P", "p.py", "instr:py:p.py#1", "changed"),
		LivePoisonFingerprint("P", "tool", "name", "phrase"),
		LivePoisonFingerprint("P", "tool", "name", "changed"),
		ContractFingerprint("C", "p.py", "tool", "hint", "write", "callee", 1),
		ContractFingerprint("C", "p.py", "tool", "hint", "write", "different", 1),
		ContractFingerprint("C", "p.py", "tool", "hint", "write", "callee", 2),
		FSFingerprint("F", "p.py", "tool", "path", "callee", 1),
		FSFingerprint("F", "p.py", "tool", "path", "callee", 2),
		FSFingerprint("F", "p.py", "tool", "other", "callee", 1),
		TransportFingerprint("T", "p.py", "sse", "cors=*", 1),
		TransportFingerprint("T", "p.py", "sse", "cors=*", 2),
		TransportFingerprint("T", "p.py", "streamable_http", "cors=*", 1),
		OAuthFingerprint("O", "p.py", "redirect", 1),
		OAuthFingerprint("O", "p.py", "redirect", 2),
		OAuthFingerprint("O", "p.py", "pkce", 1),
	}
	slices.Sort(got)
	if len(slices.Compact(got)) != len(got) {
		t.Fatal("distinct anchors collided")
	}
}

func TestDecodeSurfaceIDPath(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
		ok   bool
	}{
		{"server.py", "server.py", true},
		{"src/a%3Ab.ts", "src/a:b.ts", true},
		{"src/100%25.py", "src/100%.py", true},
		{"src/a%253Ab.py", "src/a%3Ab.py", true},
		{"src/a:b.ts", "src/a:b.ts", false},
		{"src/a%20b.ts", "src/a b.ts", false},
		{"src/%ZZ.ts", "", false},
		{"", "", true},
	} {
		got, ok := DecodeSurfaceIDPath(tc.raw)
		if ok != tc.ok || got != tc.want {
			t.Errorf("DecodeSurfaceIDPath(%q) = (%q, %v), want (%q, %v)", tc.raw, got, ok, tc.want, tc.ok)
		}
	}
}
