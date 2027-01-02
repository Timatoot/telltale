package skillaudit

import (
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/pkg/linttypes"
)

func TestFrontmatterParserEdges(t *testing.T) {
	t.Parallel()

	t.Run("no fence and empty documents", func(t *testing.T) {
		t.Parallel()
		if fm := parseFrontmatter(nil); fm.present || len(fm.issues) != 0 || fm.bodyStartLine != 0 {
			t.Fatalf("nil frontmatter = %+v", fm)
		}
		if fm := parseFrontmatter([]byte("hello\nworld\n")); fm.present || len(fm.issues) != 0 {
			t.Fatalf("plain document frontmatter = %+v", fm)
		}
		bom := append([]byte{0xEF, 0xBB, 0xBF}, []byte("---\nname: bom\n---\nbody\n")...)
		if fm := parseFrontmatter(bom); !fm.present || fm.values["name"] != "bom" {
			t.Fatalf("BOM frontmatter = %+v", fm)
		}
		commentOnly := parseFrontmatter([]byte("---\n# only comment\n   \n---\nbody\n"))
		if !commentOnly.present || len(commentOnly.keys) != 0 || len(commentOnly.issues) != 0 {
			t.Fatalf("comment-only frontmatter = %+v", commentOnly)
		}
	})

	t.Run("missing closing fence line numbers", func(t *testing.T) {
		t.Parallel()
		fm := parseFrontmatter([]byte("---\n"))
		if len(fm.issues) != 1 || fm.issues[0].kind != "missing_closing" || fm.issues[0].line != 2 {
			t.Fatalf("missing closing after opening = %+v", fm.issues)
		}
		fm = parseFrontmatter([]byte("---\nname: x\n"))
		if len(fm.issues) != 1 || fm.issues[0].kind != "missing_closing" || fm.issues[0].line != 3 {
			t.Fatalf("missing closing after line = %+v", fm.issues)
		}
	})

	t.Run("byte cap exact boundary", func(t *testing.T) {
		t.Parallel()
		makeDoc := func(total int) []byte {
			pad := total - 22
			if pad < 0 {
				t.Fatalf("total too small: %d", total)
			}
			return []byte("---\ndescription: " + strings.Repeat("a", pad) + "\n---\nbody\n")
		}
		atLimit := makeDoc(maxFrontmatterBytes)
		fm := parseFrontmatter(atLimit)
		if !fm.present || len(fm.issues) != 0 {
			t.Fatalf("exact byte limit rejected: present=%v issues=%+v", fm.present, fm.issues)
		}
		over := makeDoc(maxFrontmatterBytes + 1)
		fm = parseFrontmatter(over)
		if fm.present || len(fm.issues) != 1 || fm.issues[0].kind != "too_large" {
			t.Fatalf("oversized frontmatter = present=%v issues=%+v", fm.present, fm.issues)
		}
		if fm.rawByLine[3] != "---" {
			t.Fatalf("too_large raw line = %+v", fm.rawByLine)
		}
	})

	t.Run("line cap exact boundary", func(t *testing.T) {
		t.Parallel()
		build := func(lines int) []byte {
			var b strings.Builder
			b.WriteString("---\n")
			for i := 0; i < lines; i++ {
				b.WriteString("k")
				b.WriteString(strconv.Itoa(i))
				b.WriteString(": v\n")
			}
			b.WriteString("---\nbody\n")
			return []byte(b.String())
		}
		fm := parseFrontmatter(build(maxFrontmatterLines))
		if !fm.present || len(fm.issues) != 0 {
			t.Fatalf("exact line limit rejected: present=%v issues=%+v", fm.present, fm.issues[:min(len(fm.issues), 2)])
		}
		fm = parseFrontmatter(build(maxFrontmatterLines + 1))
		if fm.present || len(fm.issues) != 1 || fm.issues[0].kind != "too_many_lines" || fm.issues[0].line != maxFrontmatterLines+2 {
			t.Fatalf("over line limit = present=%v issues=%+v", fm.present, fm.issues)
		}
	})

	t.Run("nextRawLine splitIndent buildYAMLLines", func(t *testing.T) {
		t.Parallel()
		if _, _, ok := nextRawLine(nil, 0); ok {
			t.Fatal("nextRawLine on empty data returned ok")
		}
		if _, _, ok := nextRawLine([]byte("abc"), 3); ok {
			t.Fatal("nextRawLine at end returned ok")
		}
		line, next, ok := nextRawLine([]byte("\nabc"), 0)
		if !ok || line != "" || next != 1 {
			t.Fatalf("nextRawLine leading newline = (%q,%d,%v)", line, next, ok)
		}
		line, next, ok = nextRawLine([]byte("abc"), 0)
		if !ok || line != "abc" || next != 3 {
			t.Fatalf("nextRawLine no newline = (%q,%d,%v)", line, next, ok)
		}

		indentCases := []struct {
			line       string
			wantIndent int
			wantText   string
		}{
			{"", 0, ""},
			{"   ", 3, ""},
			{"\t a \t", 2, "a"},
			{"abc \t", 0, "abc"},
			{"  key: value  ", 2, "key: value"},
		}
		for _, tc := range indentCases {
			gotIndent, gotText := splitIndent(tc.line)
			if gotIndent != tc.wantIndent || gotText != tc.wantText {
				t.Errorf("splitIndent(%q) = (%d,%q), want (%d,%q)", tc.line, gotIndent, gotText, tc.wantIndent, tc.wantText)
			}
		}

		lines := buildYAMLLines([]rawLine{
			{num: 2, text: ""},
			{num: 3, text: "   "},
			{num: 4, text: "# comment"},
			{num: 5, text: "  key: value"},
		})
		if len(lines) != 1 || lines[0].num != 5 || lines[0].indent != 2 || lines[0].text != "key: value" {
			t.Fatalf("buildYAMLLines = %+v", lines)
		}
	})

	t.Run("computeFrontmatterKeys comments duplicates and blanks", func(t *testing.T) {
		t.Parallel()
		interior := []rawLine{
			{num: 2, text: "# fake: value"},
			{num: 3, text: ""},
			{num: 4, text: "name: first"},
			{num: 5, text: "  nested: yes"},
			{num: 6, text: "name: second"},
			{num: 7, text: "  - item"},
			{num: 8, text: "allowed-tools: Read"},
		}
		keyLines, lineKeys := computeFrontmatterKeys(interior, 0)
		if got := keyLines["name"]; got != 4 {
			t.Fatalf("name key line = %d, want 4: %+v", got, keyLines)
		}
		if _, exists := keyLines["# fake"]; exists {
			t.Fatalf("comment parsed as key: %+v", keyLines)
		}
		if lineKeys[2] != "frontmatter" || lineKeys[3] != "frontmatter" || lineKeys[4] != "name" || lineKeys[5] != "name" || lineKeys[6] != "name" || lineKeys[8] != "allowed-tools" {
			t.Fatalf("lineKeys = %+v", lineKeys)
		}
	})
}

func TestFrontmatterAnchorScanningEdges(t *testing.T) {
	t.Parallel()
	scan := func(lines ...string) []frontmatterIssue {
		raw := make([]rawLine, len(lines))
		for i, line := range lines {
			raw[i] = rawLine{num: i + 1, text: line}
		}
		return scanFrontmatterAnchors(raw)
	}

	if got := scan("description: |", "  &anchor", "  *alias", "other: &outside"); len(got) != 1 || got[0].line != 4 {
		t.Fatalf("block scalar with outside anchor = %+v", got)
	}
	if got := scan("description: |", "  key: &inner", "", "  *stillin", "next: value"); len(got) != 0 {
		t.Fatalf("blank line broke block scalar continuation: %+v", got)
	}
	if got := scan("  key: &leadingIndent"); len(got) != 1 {
		t.Fatalf("indented initial anchor missed: %+v", got)
	}
	if got := scan("description: |", "  body", "other: &equalIndent"); len(got) != 1 || got[0].line != 3 {
		t.Fatalf("equal-indent block terminator anchor = %+v", got)
	}
	if got := scan("# : &comment"); len(got) != 0 {
		t.Fatalf("comment anchor flagged: %+v", got)
	}
	if got := scan("key: value", "  &indentedTop"); len(got) != 1 {
		t.Fatalf("indented anchor after scalar missed: %+v", got)
	}
	if got := scan("     description: |", "   &exit", "  &hidden"); len(got) != 2 || got[0].line != 2 || got[1].line != 3 {
		t.Fatalf("block scalar reset indent state = %+v", got)
	}
}

func TestYAMLAnchorAliasParserEdges(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		text string
		want []string
	}{
		{"basic", "a: &anchor [*alias]", []string{"&anchor", "*alias"}},
		{"adjacent", "&a,&b", []string{"&a", "&b"}},
		{"leading space", " &a", []string{"&a"}},
		{"embedded ampersand", "x&a", nil},
		{"dash start", "- &a", []string{"&a"}},
		{"dash middle", "x-&a", nil},
		{"double quoted", `quoted: "&notanchor *notalias"`, nil},
		{"single quoted", `quoted: '&notanchor *notalias'`, nil},
		{"single quoted doubled", `['it''s', &anchor]`, []string{"&anchor"}},
		{"double quoted escaped quote", `["a\" &fake", &real]`, []string{"&real"}},
		{"double quoted escaped slash", `["a\\", &anchor]`, []string{"&anchor"}},
		{"single quote closes before comma", `'value', &anchor`, []string{"&anchor"}},
		{"single quote at end", `key: 'value'`, nil},
		{"comment at start", `# : &anchor`, nil},
		{"comment after space", "key: value # : &anchor", nil},
		{"comment after tab", "key:\t# : &anchor", nil},
		{"hash not comment next space", "key: value# : &anchor", []string{"&anchor"}},
		{"hash not comment next tab", "value#\t: &anchor", []string{"&anchor"}},
		{"URL query", "url: https://example.test/path?a=1&b=2", nil},
		{"emphasis", "description: Pair with *markdown* and R&D", nil},
		{"dedupe", "&a &a", []string{"&a"}},
		{"anchor chars", "&a-b.c,&_x:&9z", []string{"&a-b.c", "&_x", "&9z"}},
		{"invalid start dash", "&--", nil},
		{"invalid start dot", "&..", nil},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := findYAMLAnchorAliases(tc.text); !slices.Equal(got, tc.want) {
				t.Fatalf("findYAMLAnchorAliases(%q) = %v, want %v", tc.text, got, tc.want)
			}
		})
	}

	startCases := map[byte]bool{
		'a': true, 'z': true, 'A': true, 'Z': true, '0': true, '9': true, '_': true,
		'-': false, '.': false, '!': false, '@': false, 0: false,
	}
	for b, want := range startCases {
		if got := isYAMLAnchorStart(b); got != want {
			t.Errorf("isYAMLAnchorStart(%q) = %v, want %v", b, got, want)
		}
	}
}

func TestSplitKeyValueAndCommentEdges(t *testing.T) {
	t.Parallel()

	splitCases := []struct {
		name    string
		text    string
		wantKey string
		wantRaw string
		wantOK  bool
	}{
		{"simple", "key: value", "key", "value", true},
		{"empty value", "key:", "key", "", true},
		{"tab separator", "key:\tvalue", "key", "value", true},
		{"no separator", "key:value", "", "", false},
		{"quoted key colon", `"a: b": value`, `"a: b"`, "value", true},
		{"single quoted key", `'a: b': value`, `'a: b'`, "value", true},
		{"single quoted doubled", `'it''s: key': value`, `'it''s: key'`, "value", true},
		{"double escaped quote", `"a\"b: c": value`, `"a\"b: c"`, "value", true},
		{"single quote value at end", "key: 'value'", "key", "'value'", true},
		{"double quote value at end", `key: "value"`, "key", `"value"`, true},
		{"single quote unterminated", "key: 'value", "key", "'value", true},
		{"list depth", "[a: b]", "", "", false},
		{"brace depth", "{a: b}", "", "", false},
		{"mixed depth", "a [b: c]", "", "", false},
		{"unmatched close bracket", "]a: b", "]a", "b", true},
		{"unmatched close brace", "x} : y", "x}", "y", true},
		{"empty key", "   : value", "", "", false},
		{"second colon", "a: b: c", "a", "b: c", true},
	}
	for _, tc := range splitCases {
		tc := tc
		t.Run("split/"+tc.name, func(t *testing.T) {
			t.Parallel()
			key, raw, ok := splitKeyValue(tc.text)
			if key != tc.wantKey || raw != tc.wantRaw || ok != tc.wantOK {
				t.Fatalf("splitKeyValue(%q) = (%q,%q,%v), want (%q,%q,%v)", tc.text, key, raw, ok, tc.wantKey, tc.wantRaw, tc.wantOK)
			}
		})
	}

	commentCases := []struct {
		name string
		raw  string
		want string
	}{
		{"space comment", "key: value # comment", "key: value"},
		{"hash embedded", "key: value#notcomment", "key: value#notcomment"},
		{"tab comment", "key: value\t# comment", "key: value"},
		{"full comment", "# full comment", ""},
		{"indented comment", "  # indented", ""},
		{"double quoted hash", `key: "a # b" # real`, `key: "a # b"`},
		{"single quoted hash", `key: 'a # b' # real`, `key: 'a # b'`},
		{"double escaped quote hash", `key: "a \" # not" # real`, `key: "a \" # not"`},
		{"double escaped slash", `key: "a\\" # real`, `key: "a\\"`},
		{"single doubled quote hash", `key: 'it''s # not' # real`, `key: 'it''s # not'`},
		{"bracket hash", "key: [a, b # not] # real", "key: [a, b # not]"},
		{"brace hash", "key: {a: b # not} # real", "key: {a: b # not}"},
		{"unmatched close bracket", "a] # comment", "a]"},
		{"closed bracket", "a[b] # comment", "a[b]"},
		{"quote at end", "key: 'value'", "key: 'value'"},
		{"quote comma comment", "key: 'value', # comment", "key: 'value',"},
		{"trailing spaces", "abc   ", "abc"},
	}
	for _, tc := range commentCases {
		tc := tc
		t.Run("comment/"+tc.name, func(t *testing.T) {
			t.Parallel()
			if got := stripInlineComment(tc.raw); got != tc.want {
				t.Fatalf("stripInlineComment(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestYAMLScalarAndUnescapeEdges(t *testing.T) {
	t.Parallel()
	unescapeCases := []struct {
		raw  string
		want string
	}{
		{"plain", "plain"},
		{`\na`, "\na"},
		{`\r`, "\r"},
		{`\t`, "\t"},
		{`\b`, "\b"},
		{`\f`, "\f"},
		{`\0`, "\x00"},
		{`\\`, `\`},
		{`\"`, `"`},
		{`\/`, "/"},
		{`\q`, "q"},
		{`abc\`, `abc\`},
		{`\u0041`, "A"},
		{`\u00E9`, "é"},
		{`\U0001F600`, "😀"},
		{`\x41`, "A"},
		{`\u12`, "u12"},
		{`\U0001`, "U0001"},
		{`\xZZ`, "xZZ"},
		{`\uD800`, "uD800"},
		{`\x80`, "x80"},
	}
	for _, tc := range unescapeCases {
		if got := unescapeYAMLDouble(tc.raw); got != tc.want {
			t.Errorf("unescapeYAMLDouble(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	scalarCases := []struct {
		raw  string
		want string
	}{
		{`""`, ""},
		{`''`, ""},
		{`"hello"`, "hello"},
		{`'hello'`, "hello"},
		{`'it''s'`, "it's"},
		{`"line\nbreak"`, "line\nbreak"},
		{`"tab\tend"`, "tab\tend"},
		{`'literal\n'`, `literal\n`},
		{"abc", "abc"},
		{`"unterminated`, `"unterminated`},
		{`unterminated"`, `unterminated"`},
		{`'unterminated`, `'unterminated`},
		{`unterminated'`, `unterminated'`},
		{"a", "a"},
		{`"`, `"`},
		{`'`, `'`},
	}
	for _, tc := range scalarCases {
		if got := parseScalar(tc.raw); got != tc.want {
			t.Errorf("parseScalar(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	hexCases := []struct {
		s     string
		start int
		n     int
		want  rune
		ok    bool
	}{
		{"41", 0, 2, 'A', true},
		{"0041", 0, 4, 'A', true},
		{"0001F600", 0, 8, '😀', true},
		{"123", 0, 4, 0, false},
		{"0041", 0, 3, 0, false},
		{"ZZZZ", 0, 4, 0, false},
		{"80", 0, 2, 0, false},
		{"41", 1, 2, 0, false},
		{"", 0, 2, 0, false},
	}
	for _, tc := range hexCases {
		got, ok := parseHexRune(tc.s, tc.start, tc.n)
		if got != tc.want || ok != tc.ok {
			t.Errorf("parseHexRune(%q,%d,%d) = (%q,%v), want (%q,%v)", tc.s, tc.start, tc.n, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParseInlineListEdges(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		raw    string
		want   []any
		wantOK bool
	}{
		{"empty", "[]", []any{}, true},
		{"empty spaces", "[   ]", []any{}, true},
		{"simple", "[a, b]", []any{"a", "b"}, true},
		{"trailing comma", "[a,b,]", []any{"a", "b"}, true},
		{"quoted commas", `["a,b", 'c''d', e]`, []any{"a,b", "c'd", "e"}, true},
		{"nested groups", "[[a,b], {c: d}, e]", []any{"[a,b]", "{c: d}", "e"}, true},
		{"double escape list", `["a\\", b]`, []any{`a\`, "b"}, true},
		{"invalid prefix", "x]", nil, false},
		{"unclosed", "[abc", nil, false},
		{"single bracket", "[", nil, false},
		{"plain word", "a", nil, false},
		{"single item", "[a]", []any{"a"}, true},
		{"nested list", "[[a]]", []any{"[a]"}, true},
		{"extra close", "[a]]", []any{"a]"}, true},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := parseInlineList(tc.raw)
			if ok != tc.wantOK || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("parseInlineList(%q) = (%#v,%v), want (%#v,%v)", tc.raw, got, ok, tc.want, tc.wantOK)
			}
		})
	}

	var b strings.Builder
	b.WriteByte('[')
	b.WriteString(strings.Repeat("a,", 2049))
	b.WriteString("a]")
	items, ok := parseInlineList(b.String())
	if !ok || len(items) != maxYAMLListItems {
		t.Fatalf("large list = (%d,%v), want (%d,true)", len(items), ok, maxYAMLListItems)
	}
}

func TestYAMLParserHelpersDirect(t *testing.T) {
	t.Parallel()

	seqCases := []struct {
		text string
		want string
	}{
		{"", ""},
		{"abc", ""},
		{"- a", "a"},
		{"-\t a", "a"},
		{"-", ""},
		{"- -", "-"},
	}
	for _, tc := range seqCases {
		if got := sequenceRest(tc.text); got != tc.want {
			t.Errorf("sequenceRest(%q) = %q, want %q", tc.text, got, tc.want)
		}
	}

	p := &yamlParser{lines: []yamlLine{{num: 1, indent: 0, text: "a: b"}}}
	val, next := p.parseBlock(0, 0, maxYAMLDepth)
	m, ok := val.(map[string]any)
	if !ok || m["a"] != "b" || next != 1 {
		t.Fatalf("parseBlock at exact depth = (%#v,%d)", val, next)
	}
	if val, next := p.parseBlock(0, 0, maxYAMLDepth+1); val != nil || next != 0 {
		t.Fatalf("parseBlock over depth = (%#v,%d), want (nil,0)", val, next)
	}
	if val, next := (&yamlParser{}).parseBlock(0, 0, 0); val != nil || next != 0 {
		t.Fatalf("parseBlock empty parser = (%#v,%d)", val, next)
	}
	if val, next := p.parseBlock(1, 0, 0); val != nil || next != 1 {
		t.Fatalf("parseBlock i==len = (%#v,%d)", val, next)
	}
	indented := &yamlParser{lines: []yamlLine{{num: 1, indent: 2, text: "a: b"}}}
	if val, next := indented.parseBlock(0, 5, 0); val == nil || len(val.(map[string]any)) != 0 || next != 0 {
		t.Fatalf("parseBlock larger requested indent = (%#v,%d)", val, next)
	}

	mapParser := &yamlParser{lines: []yamlLine{
		{num: 1, indent: 0, text: "not a mapping"},
		{num: 2, indent: 0, text: "a: b"},
	}}
	values, next := mapParser.parseMap(0, 0, 0)
	if values["a"] != "b" || next != 2 {
		t.Fatalf("parseMap invalid line skip = (%#v,%d)", values, next)
	}

	// parseValue direct boundary and branch tests.
	if got, next := (&yamlParser{}).parseValue("", 0, 0, maxYAMLDepth); got != nil || next != 0 {
		t.Fatalf("parseValue max depth = (%#v,%d), want (nil,0)", got, next)
	}
	if got, next := (&yamlParser{}).parseValue("", 0, 0, 0); got != "" || next != 0 {
		t.Fatalf("parseValue end of lines = (%#v,%d), want (\"\",0)", got, next)
	}
	valueParser := &yamlParser{lines: []yamlLine{{num: 1, indent: 0, text: "b: x"}}}
	if got, next := valueParser.parseValue("", 0, 0, 0); got != "" || next != 0 {
		t.Fatalf("parseValue equal-indent sibling = (%#v,%d), want (\"\",0)", got, next)
	}
	seqValueParser := &yamlParser{lines: []yamlLine{
		{num: 1, indent: 0, text: "- a"},
		{num: 2, indent: 0, text: "- b"},
		{num: 3, indent: 0, text: "next: yes"},
	}}
	seqVal, seqNext := seqValueParser.parseValue("", 0, 0, 0)
	if list, ok := seqVal.([]any); !ok || !slices.Equal(list, []any{"a", "b"}) || seqNext != 2 {
		t.Fatalf("parseValue same-indent sequence = (%#v,%d)", seqVal, seqNext)
	}
}

func TestYAMLParserSequenceAndMapEdges(t *testing.T) {
	t.Parallel()

	t.Run("parseSequence depth and loop stop", func(t *testing.T) {
		t.Parallel()
		p := &yamlParser{lines: []yamlLine{{num: 1, indent: 0, text: "- a"}}}
		got, next := p.parseSequence(0, 0, maxYAMLDepth)
		if !slices.Equal(got, []any{"a"}) || next != 1 {
			t.Fatalf("parseSequence exact depth = (%#v,%d)", got, next)
		}
		nonSeq := &yamlParser{lines: []yamlLine{{num: 1, indent: 0, text: "a: b"}}}
		if got, next := nonSeq.parseSequence(0, 0, 0); len(got) != 0 || next != 0 {
			t.Fatalf("parseSequence non-sequence line = (%#v,%d)", got, next)
		}
		mismatch := &yamlParser{lines: []yamlLine{{num: 1, indent: 1, text: "- a"}}}
		if got, next := mismatch.parseSequence(0, 0, 0); len(got) != 0 || next != 0 {
			t.Fatalf("parseSequence indent mismatch = (%#v,%d)", got, next)
		}
		equalIndentAfterEmpty := &yamlParser{lines: []yamlLine{
			{num: 1, indent: 0, text: "-"},
			{num: 2, indent: 0, text: "a: b"},
		}}
		if got, next := equalIndentAfterEmpty.parseSequence(0, 0, 0); !slices.Equal(got, []any{""}) || next != 1 {
			t.Fatalf("parseSequence equal-indent after empty item = (%#v,%d)", got, next)
		}
	})

	t.Run("empty item with and without nested block", func(t *testing.T) {
		t.Parallel()
		plain := &yamlParser{lines: []yamlLine{{num: 1, indent: 0, text: "-"}}}
		got, next := plain.parseSequence(0, 0, 0)
		if !slices.Equal(got, []any{""}) || next != 1 {
			t.Fatalf("empty sequence item = (%#v,%d)", got, next)
		}
		nested := &yamlParser{lines: []yamlLine{
			{num: 1, indent: 0, text: "-"},
			{num: 2, indent: 2, text: "child: value"},
			{num: 3, indent: 2, text: "second: value"},
		}}
		got, next = nested.parseSequence(0, 0, 0)
		if len(got) != 1 || next != 3 {
			t.Fatalf("nested empty sequence item = (%#v,%d)", got, next)
		}
		child, ok := got[0].(map[string]any)
		if !ok || child["child"] != "value" || child["second"] != "value" {
			t.Fatalf("nested empty item value = %#v", got[0])
		}
	})

	t.Run("sequence map item indentation and consumption", func(t *testing.T) {
		t.Parallel()
		p := &yamlParser{lines: []yamlLine{
			{num: 1, indent: 0, text: "- key:"},
			{num: 2, indent: 2, text: "sibling: value"},
		}}
		got, next := p.parseSequence(0, 0, 0)
		if len(got) != 1 || next != 2 {
			t.Fatalf("item sibling parse = (%#v,%d)", got, next)
		}
		item, ok := got[0].(map[string]any)
		if !ok || item["key"] != "" || item["sibling"] != "value" {
			t.Fatalf("item map = %#v, want key empty and sibling value", item)
		}
	})

	t.Run("sequence map item nested consumption preserves outer key", func(t *testing.T) {
		t.Parallel()
		p := &yamlParser{lines: []yamlLine{
			{num: 1, indent: 0, text: "- key:"},
			{num: 2, indent: 4, text: "child: x"},
			{num: 3, indent: 2, text: "sibling: y"},
		}}
		got, next := p.parseSequence(0, 0, 0)
		if len(got) != 1 || next != 3 {
			t.Fatalf("nested item parse = (%#v,%d)", got, next)
		}
		item, ok := got[0].(map[string]any)
		if !ok {
			t.Fatalf("item type = %T", got[0])
		}
		if _, leaked := item["child"]; leaked {
			t.Fatalf("nested child leaked to item top-level: %#v", item)
		}
		nested, ok := item["key"].(map[string]any)
		if !ok || nested["child"] != "x" || item["sibling"] != "y" {
			t.Fatalf("item contents = %#v", item)
		}
		if got, next := (&yamlParser{lines: []yamlLine{{num: 1, indent: 0, text: "- key:"}}}).parseSequence(0, 0, 0); len(got) != 1 || next != 1 {
			t.Fatalf("single empty-value map item = (%#v,%d)", got, next)
		}
	})

	t.Run("sequence item followed by root sibling", func(t *testing.T) {
		t.Parallel()
		fm := parseFrontmatter([]byte("---\nitems:\n- key: val\nname: kept\n---\nbody\n"))
		if !fm.present || fm.values["name"] != "kept" {
			t.Fatalf("root name after sequence = %#v", fm.values)
		}
		items, ok := fm.values["items"].([]any)
		if !ok || len(items) != 1 {
			t.Fatalf("items = %#v", fm.values["items"])
		}
		item, ok := items[0].(map[string]any)
		if !ok || item["key"] != "val" {
			t.Fatalf("item = %#v", items[0])
		}
		if _, leaked := item["name"]; leaked {
			t.Fatalf("root key leaked into sequence item: %#v", item)
		}
	})

	t.Run("same-indent sequence values for key", func(t *testing.T) {
		t.Parallel()
		fm := parseFrontmatter([]byte("---\nallowed-tools:\n- Read\n- Grep\nname: kept\n---\nbody\n"))
		if !fm.present || fm.values["name"] != "kept" {
			t.Fatalf("name after same-indent sequence = %#v", fm.values)
		}
		got := listStrings(t, fm.values["allowed-tools"])
		if !slices.Equal(got, []string{"Read", "Grep"}) {
			t.Fatalf("allowed-tools = %v", got)
		}
	})

	t.Run("parseMap value count cap", func(t *testing.T) {
		t.Parallel()
		lines := make([]yamlLine, maxYAMLListItems+1)
		for i := range lines {
			lines[i] = yamlLine{num: i + 1, indent: 0, text: "k" + strconv.Itoa(i) + ": v"}
		}
		p := &yamlParser{lines: lines}
		values, _ := p.parseMap(0, 0, 0)
		if len(values) != maxYAMLListItems {
			t.Fatalf("parseMap values = %d, want %d", len(values), maxYAMLListItems)
		}
	})

	t.Run("parseSequence list count cap", func(t *testing.T) {
		t.Parallel()
		lines := make([]yamlLine, maxYAMLListItems+1)
		for i := range lines {
			lines[i] = yamlLine{num: i + 1, indent: 0, text: "- a"}
		}
		p := &yamlParser{lines: lines}
		list, _ := p.parseSequence(0, 0, 0)
		if len(list) != maxYAMLListItems {
			t.Fatalf("parseSequence list = %d, want %d", len(list), maxYAMLListItems)
		}
	})
}

func TestTrapsHelperEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("splitAllowedToolList and allowedToolTokens caps", func(t *testing.T) {
		t.Parallel()
		if got := splitAllowedToolList("Read, Grep"); !slices.Equal(got, []string{"Read", "Grep"}) {
			t.Fatalf("splitAllowedToolList simple = %v", got)
		}
		if got := splitAllowedToolList("Bash(git status), Read"); !slices.Equal(got, []string{"Bash(git status)", "Read"}) {
			t.Fatalf("splitAllowedToolList parens = %v", got)
		}
		if got := splitAllowedToolList("Read) Grep"); !slices.Equal(got, []string{"Read)", "Grep"}) {
			t.Fatalf("splitAllowedToolList stray close = %v", got)
		}
		if got := splitAllowedToolList("Bash(git status) Read"); !slices.Equal(got, []string{"Bash(git status)", "Read"}) {
			t.Fatalf("splitAllowedToolList close then space = %v", got)
		}

		many := make([]string, 513)
		for i := range many {
			many[i] = "T" + strconv.Itoa(i)
		}
		text := strings.Join(many, ", ")
		if got := splitAllowedToolList(text); len(got) != 512 {
			t.Fatalf("splitAllowedToolList cap = %d, want 512", len(got))
		}
		items := make([]any, 513)
		for i := range items {
			items[i] = "T" + strconv.Itoa(i)
		}
		if got := allowedToolTokens(items); len(got) != 512 {
			t.Fatalf("allowedToolTokens cap = %d, want 512", len(got))
		}
	})

	t.Run("isBroadAllowedTool parenthesized forms", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			token string
			want  bool
		}{
			{"*", true},
			{"**", true},
			{"Bash(*) ", true},
			{"Foo(bar*)", false},
			{"Foo(*", true},
			{"Bash(git status)", false},
			{"Bash(rm -rf *)", true},
			{"Foo(bar)", false},
			{"(*) ", true},
			{"", false},
		}
		for _, tc := range cases {
			if got := isBroadAllowedTool(tc.token); got != tc.want {
				t.Errorf("isBroadAllowedTool(%q) = %v, want %v", tc.token, got, tc.want)
			}
		}
	})

	t.Run("hookIndicators depth cap", func(t *testing.T) {
		t.Parallel()
		var nested any = "PostToolUse"
		for i := 0; i < 8; i++ {
			nested = []any{nested}
		}
		if got := hookIndicators(nested); !slices.Equal(got, []string{"PostToolUse"}) {
			t.Fatalf("hookIndicators exact depth = %v", got)
		}
		deep := any("PostToolUse")
		for i := 0; i < 10; i++ {
			deep = map[string]any{"k": deep}
		}
		if got := hookIndicators(deep); len(got) != 0 {
			t.Fatalf("hookIndicators deep map = %v, want none", got)
		}
		deepSlice := any("PostToolUse")
		for i := 0; i < 10; i++ {
			deepSlice = []any{deepSlice}
		}
		if got := hookIndicators(deepSlice); len(got) != 0 {
			t.Fatalf("hookIndicators deep slice = %v, want none", got)
		}
		mapKey := map[string]any{"PreToolUse": "x", "nested": map[string]any{"stop": "Stop"}}
		if got := hookIndicators(mapKey); !slices.Equal(got, []string{"PreToolUse", "Stop"}) {
			t.Fatalf("hookIndicators map keys = %v", got)
		}
	})

	t.Run("scalarOrValueText", func(t *testing.T) {
		t.Parallel()
		if got := scalarOrValueText("  hello  "); got != "hello" {
			t.Fatalf("string trim = %q", got)
		}
		if got := scalarOrValueText([]any{"a", 1, "b"}); got != "a, b" {
			t.Fatalf("list mixed = %q", got)
		}
		items := make([]any, 10)
		for i := range items {
			items[i] = strconv.Itoa(i)
		}
		if got := scalarOrValueText(items); got != "0, 1, 2, 3, 4, 5, 6, 7" {
			t.Fatalf("list cap = %q", got)
		}
		if got := scalarOrValueText(map[string]any{"a": 1}); got != "" {
			t.Fatalf("map value = %q", got)
		}
		if got := scalarOrValueText(nil); got != "" {
			t.Fatalf("nil value = %q", got)
		}
	})
}

func TestAuditHelperEdges(t *testing.T) {
	t.Parallel()

	t.Run("fieldPathAtLine boundaries", func(t *testing.T) {
		t.Parallel()
		fm := parsedFrontmatter{
			present:       true,
			bodyStartLine: 4,
			lineKeys:      map[int]string{1: "name", 2: ""},
		}
		cases := []struct {
			fm   parsedFrontmatter
			line int
			want string
		}{
			{fm, 1, "name"},
			{fm, 2, "frontmatter"},
			{fm, 3, "frontmatter"},
			{fm, 4, "body"},
			{fm, 5, "body"},
			{parsedFrontmatter{}, 1, "body"},
		}
		for _, tc := range cases {
			if got := fieldPathAtLine(tc.fm, tc.line); got != tc.want {
				t.Errorf("fieldPathAtLine(line=%d) = %q, want %q", tc.line, got, tc.want)
			}
		}
	})

	t.Run("forEachLine boundaries", func(t *testing.T) {
		t.Parallel()
		collect := func(content string) []string {
			var out []string
			forEachLine([]byte(content), func(lineNum int, line string) {
				out = append(out, strconv.Itoa(lineNum)+":"+line)
			})
			return out
		}
		if got := collect(""); len(got) != 0 {
			t.Fatalf("empty content lines = %v", got)
		}
		if got := collect("\n"); !slices.Equal(got, []string{"1:"}) {
			t.Fatalf("leading newline lines = %v", got)
		}
		if got := collect("\na"); !slices.Equal(got, []string{"1:", "2:a"}) {
			t.Fatalf("leading newline text lines = %v", got)
		}
		if got := collect("a\r\nb\r\n"); !slices.Equal(got, []string{"1:a", "2:b"}) {
			t.Fatalf("CRLF lines = %v", got)
		}
		if got := collect("a\nb"); !slices.Equal(got, []string{"1:a", "2:b"}) {
			t.Fatalf("unterminated last line = %v", got)
		}
	})

	t.Run("lineNumberAt boundaries", func(t *testing.T) {
		t.Parallel()
		content := []byte("a\nb\nc")
		cases := []struct {
			offset int
			want   int
		}{
			{-1, 1}, {0, 1}, {1, 1}, {2, 2}, {3, 2}, {5, 3}, {10, 3},
		}
		for _, tc := range cases {
			if got := lineNumberAt(content, tc.offset); got != tc.want {
				t.Errorf("lineNumberAt(%d) = %d, want %d", tc.offset, got, tc.want)
			}
		}
	})

	t.Run("findRenderTimeShellInterpolation edges", func(t *testing.T) {
		t.Parallel()
		if idx, cmd, ok := findRenderTimeShellInterpolation("plain"); ok || cmd != "" || idx != -1 {
			t.Fatalf("plain line = (%d,%q,%v)", idx, cmd, ok)
		}
		if idx, cmd, ok := findRenderTimeShellInterpolation("hello!"); ok || cmd != "" || idx != -1 {
			t.Fatalf("trailing bang = (%d,%q,%v)", idx, cmd, ok)
		}
		if idx, cmd, ok := findRenderTimeShellInterpolation("!`echo`"); !ok || idx != 0 || cmd != "echo" {
			t.Fatalf("leading interpolation = (%d,%q,%v)", idx, cmd, ok)
		}
		if idx, cmd, ok := findRenderTimeShellInterpolation("!`"); ok || idx != -1 || cmd != "" {
			t.Fatalf("empty unterminated = (%d,%q,%v)", idx, cmd, ok)
		}
		if idx, cmd, ok := findRenderTimeShellInterpolation("!`echo"); !ok || idx != 0 || cmd != "echo" {
			t.Fatalf("unterminated = (%d,%q,%v)", idx, cmd, ok)
		}
		if idx, cmd, ok := findRenderTimeShellInterpolation("\\!`echo`"); ok || idx != -1 || cmd != "" {
			t.Fatalf("escaped interpolation = (%d,%q,%v)", idx, cmd, ok)
		}
	})
}

func TestAuditFindingDedupeAndExtractionEdges(t *testing.T) {
	t.Parallel()
	surface := "skills/edge/SKILL.md"

	t.Run("no frontmatter uses nil keys", func(t *testing.T) {
		t.Parallel()
		result := AuditSkill(surface, []byte("plain body text\n"), Options{})
		if result.FrontmatterKeys != nil {
			t.Fatalf("FrontmatterKeys = %#v, want nil", result.FrontmatterKeys)
		}
	})

	t.Run("duplicate sanitized keys dedupe", func(t *testing.T) {
		t.Parallel()
		key1 := strings.Repeat("a", 128) + "1"
		key2 := strings.Repeat("a", 128) + "2"
		content := "---\n" + key1 + ": v\n" + key2 + ": v\n---\nbody\n"
		result := AuditSkill(surface, []byte(content), Options{})
		if len(result.FrontmatterKeys) != 1 || result.FrontmatterKeys[0] != strings.Repeat("a", 128) {
			t.Fatalf("FrontmatterKeys = %#v, want single truncated key", result.FrontmatterKeys)
		}
	})

	t.Run("anchor issue field path uses current key", func(t *testing.T) {
		t.Parallel()
		content := "---\nname: anchor\ndefaults: &base\n  command: echo ok\ncopy: *base\n---\nbody\n"
		result := AuditSkill(surface, []byte(content), Options{})
		got := findingsByRule(result.Findings, RuleFrontmatterPrivilegeTrap)
		if len(got) == 0 {
			t.Fatal("anchor findings missing")
		}
		found := false
		for _, finding := range got {
			if finding.Line == 3 && finding.FieldPath == "defaults" {
				found = true
			}
			if finding.Line == 5 && finding.FieldPath != "copy" {
				t.Fatalf("copy anchor field path = %q", finding.FieldPath)
			}
		}
		if !found {
			t.Fatalf("anchor field path missing defaults: %+v", got)
		}
	})

	t.Run("allowed-tools excerpt selection", func(t *testing.T) {
		t.Parallel()
		single := "---\nname: trap\nallowed-tools: [Bash(*), Read]\n---\nbody\n"
		got := findingsByRule(AuditSkill(surface, []byte(single), Options{}).Findings, RuleFrontmatterPrivilegeTrap)
		if len(got) != 1 || !strings.Contains(got[0].Excerpt, "Read") {
			t.Fatalf("single-line excerpt = %+v", got)
		}
		multiline := "---\nname: trap\nallowed-tools:\n  - Bash(*)\n  - Read\n---\nbody\n"
		got = findingsByRule(AuditSkill(surface, []byte(multiline), Options{}).Findings, RuleFrontmatterPrivilegeTrap)
		if len(got) != 1 || !strings.Contains(got[0].Excerpt, "Bash(*)") {
			t.Fatalf("multiline excerpt = %+v", got)
		}
	})

	t.Run("hooks without indicators and model detail", func(t *testing.T) {
		t.Parallel()
		hooks := "---\nname: h\nhooks: true\n---\nbody\n"
		got := findingsByRule(AuditSkill(surface, []byte(hooks), Options{}).Findings, RuleFrontmatterPrivilegeTrap)
		if len(got) != 1 || strings.Contains(got[0].Detail, "()") {
			t.Fatalf("hook detail without indicators = %+v", got)
		}
		model := "---\nname: m\nmodel: weak-model\n---\nbody\n"
		got = findingsByRule(AuditSkill(surface, []byte(model), Options{}).Findings, RuleFrontmatterPrivilegeTrap)
		if len(got) != 1 || !strings.Contains(got[0].Detail, `forces model override to "weak-model"`) {
			t.Fatalf("model detail = %+v", got)
		}
		emptyModel := "---\nname: m\nmodel: \"\"\n---\nbody\n"
		got = findingsByRule(AuditSkill(surface, []byte(emptyModel), Options{}).Findings, RuleFrontmatterPrivilegeTrap)
		if len(got) != 1 || strings.Contains(got[0].Detail, "forces model override") {
			t.Fatalf("empty model detail = %+v", got)
		}
	})

	t.Run("sortFindings dedupe single-field boundaries", func(t *testing.T) {
		t.Parallel()
		base := linttypes.Finding{
			RuleID: RuleMaliciousPrimitive, CheckID: CheckSKL03, Severity: linttypes.SeverityHigh,
			Deterministic: true, Title: "t", Summary: "s", Remediation: "r",
			Surface: "surface", FieldPath: "body", Line: 3, Detail: "d", Excerpt: "e",
		}
		if got := sortFindings(nil); got != nil {
			t.Fatalf("nil sort = %#v", got)
		}
		if got := sortFindings([]linttypes.Finding{base, base}); len(got) != 1 {
			t.Fatalf("exact duplicate findings = %d, want 1", len(got))
		}
		mutations := []struct {
			name   string
			mutate func(*linttypes.Finding)
		}{
			{"rule", func(f *linttypes.Finding) { f.RuleID = RuleLethalTrifecta }},
			{"check", func(f *linttypes.Finding) { f.CheckID = CheckSKL02 }},
			{"surface", func(f *linttypes.Finding) { f.Surface = "other" }},
			{"field", func(f *linttypes.Finding) { f.FieldPath = "frontmatter" }},
			{"line", func(f *linttypes.Finding) { f.Line = 4 }},
			{"detail", func(f *linttypes.Finding) { f.Detail = "other" }},
			{"excerpt", func(f *linttypes.Finding) { f.Excerpt = "other" }},
		}
		for _, tc := range mutations {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				other := base
				tc.mutate(&other)
				got := sortFindings([]linttypes.Finding{other, base})
				if len(got) != 2 {
					t.Fatalf("findings differing in %s collapsed to %d", tc.name, len(got))
				}
			})
		}
	})
}

func TestBoundedRedactedExcerptEdges(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		value string
		limit int
		want  string
	}{
		{"zero limit", "abc", 0, ""},
		{"negative limit", "abc", -1, ""},
		{"empty", "", 10, ""},
		{"exact fit", "abcd", 4, "abcd"},
		{"truncated", "abcde", 4, "abcd"},
		{"utf8 token stop", "aé", 2, "a"},
		{"ellipsis exact fit", "ab\x00", 5, "ab..."},
		{"ellipsis no fit", "ab\x00", 4, "ab"},
		{"control token overflow", "\x00\x00", 10, "<U+0000>"},
		{"whitespace escaping", "a\nb\rc\td", 160, "a b c d"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := boundedRedactedExcerpt(tc.value, tc.limit); got != tc.want {
				t.Fatalf("boundedRedactedExcerpt(%q,%d) = %q, want %q", tc.value, tc.limit, got, tc.want)
			}
		})
	}
}

func TestEscapeAndUnicodeRuneEdges(t *testing.T) {
	t.Parallel()
	escapeCases := []struct {
		r    rune
		want string
	}{
		{'\n', " "}, {'\r', " "}, {'\t', " "},
		{'\x00', "<U+0000>"}, {0x1f, "<U+001F>"}, {0x7f, "<U+007F>"},
		{0x202a, "<U+202A>"}, {0x202e, "<U+202E>"}, {0x2066, "<U+2066>"}, {0x2069, "<U+2069>"},
		{0xe0000, "<U+E0000>"}, {0xe007f, "<U+E007F>"}, {0x200b, "<U+200B>"},
		{'a', "a"}, {'é', "é"},
	}
	for _, tc := range escapeCases {
		if got := escapeExcerptRune(tc.r); got != tc.want {
			t.Errorf("escapeExcerptRune(U+%04X) = %q, want %q", tc.r, got, tc.want)
		}
	}

	bidi := map[rune]bool{
		0x2029: false, 0x202a: true, 0x202e: true, 0x202f: false,
		0x2065: false, 0x2066: true, 0x2069: true, 0x206a: false,
	}
	for r, want := range bidi {
		if got := isBidiControlRune(r); got != want {
			t.Errorf("isBidiControlRune(U+%04X) = %v, want %v", r, got, want)
		}
	}
	tag := map[rune]bool{0xdffff: false, 0xe0000: true, 0xe007f: true, 0xe0080: false}
	for r, want := range tag {
		if got := isUnicodeTagRune(r); got != want {
			t.Errorf("isUnicodeTagRune(U+%04X) = %v, want %v", r, got, want)
		}
	}
	if !isInvisibleFormatRune(0x200b) || isInvisibleFormatRune(0x202e) || isInvisibleFormatRune(0xe0041) {
		t.Fatal("isInvisibleFormatRune classification mismatch")
	}
}

func TestRedactionAndEntropyHelpers(t *testing.T) {
	t.Parallel()

	t.Run("redactHighEntropySecrets", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			in   string
			want string
		}{
			{"empty", "", ""},
			{"assignment prefix", "api_key=secret", "api_key=[REDACTED]"},
			{"already redacted assignment", "api_key=REDACTEDVALUE", "api_key=REDACTEDVALUE"},
			{"pem", "-----BEGIN RSA PRIVATE KEY----- body", "[REDACTED PEM PRIVATE KEY] body"},
			{"known secret", "key AKIAABCDEFGHIJKLMNOP done", "key [REDACTED] done"},
			{"jwt", "Bearer eyJabcdefgh.abcdefgh.abcdefgh end", "Bearer [REDACTED] end"},
			{"redacted token unchanged", "prefix REDACTEDLongTokenABC123456789 end", "prefix REDACTEDLongTokenABC123456789 end"},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				if got := redactHighEntropySecrets(tc.in); got != tc.want {
					t.Fatalf("redactHighEntropySecrets(%q) = %q, want %q", tc.in, got, tc.want)
				}
			})
		}
	})

	t.Run("looksHighEntropySecret table", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name  string
			token string
			want  bool
		}{
			{"short 23", strings.Repeat("Ab1", 7) + "Z", false},
			{"len24 two classes mixed", "AbCdEfGhIjKlMnOpQrStUvWx", true},
			{"len24 lower upper only low entropy", "abcdefABCDEFabcdefABCDEF", false},
			{"len24 lower digit medium entropy", "abcdef012345abcdef012345", true},
			{"len24 letters low entropy below final threshold", "abcdABCDabcdABCDabcdABCD", false},
			{"len24 single class", strings.Repeat("a", 24), false},
			{"len24 repeated three symbols", strings.Repeat("aB1", 8), false},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				if got := looksHighEntropySecret(tc.token); got != tc.want {
					t.Fatalf("looksHighEntropySecret(%q) = %v, want %v", tc.token, got, tc.want)
				}
			})
		}
	})

	t.Run("shannonEntropy and truncateUTF8", func(t *testing.T) {
		t.Parallel()
		if got := shannonEntropy(""); got != 0 {
			t.Fatalf("empty entropy = %v", got)
		}
		if got := shannonEntropy("aaaa"); got != 0 {
			t.Fatalf("constant entropy = %v", got)
		}
		if got := shannonEntropy("ab"); got != 1 {
			t.Fatalf("binary entropy = %v", got)
		}
		if got := truncateUTF8("abc", 0); got != "" {
			t.Fatalf("zero limit truncate = %q", got)
		}
		if got := truncateUTF8("abc", -1); got != "" {
			t.Fatalf("negative limit truncate = %q", got)
		}
		if got := truncateUTF8("abc", 5); got != "abc" {
			t.Fatalf("short truncate = %q", got)
		}
		if got := truncateUTF8("éé", 3); got != "é" {
			t.Fatalf("utf8 truncate = %q", got)
		}
		if got := truncateUTF8(string([]byte{'a', 'b', 0x80}), 2); got != "a" {
			t.Fatalf("invalid utf8 truncate = %q", got)
		}
		if got := truncateUTF8(string([]byte{0x80, 0x80, 0x80}), 2); got != "" {
			t.Fatalf("all-continuation utf8 truncate = %q", got)
		}
	})
}

func TestSudoAndNegationHelpers(t *testing.T) {
	t.Parallel()

	t.Run("isSudoCommandToken table", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			token string
			want  bool
		}{
			{"rm", true},
			{"apt-get", true},
			{"/usr/bin/chmod", true},
			{"./script", true},
			{".x", true},
			{"/", true},
			{".", false},
			{"~", false},
			{"$a", true},
			{"$_", true},
			{"$1", false},
			{"$", false},
			{"$-", false},
			{"$(echo rm)", true},
			{"${HOME}/x", true},
			{"`echo hi`", true},
			{"``", false},
			{"`a`", true},
			{"abc`", false},
			{"`abc", false},
			{"--option", true},
			{"--", true},
			{"-u", true},
			{"-1", false},
			{"-", false},
			{"", false},
			{"!", false},
			{"a!b", false},
			{"ok_name", true},
			{"ok-name", true},
			{"cmd@host", true},
			{"a$b", false},
			{"_", true},
			{"1", true},
			{"rm,", true},
			{"(rm)", true},
			{"\"rm\"", true},
			{"A=1", true},
			{"A=", true},
			{"=abc", false},
		}
		for _, tc := range cases {
			if got := isSudoCommandToken(tc.token); got != tc.want {
				t.Errorf("isSudoCommandToken(%q) = %v, want %v", tc.token, got, tc.want)
			}
		}
	})

	t.Run("isEnvAssignmentToken", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			token string
			want  bool
		}{
			{"A=1", true},
			{"_A=1", true},
			{"FOO=bar", true},
			{"AB_C=1", true},
			{"A=B", true},
			{"=abc", false},
			{"ABC=", false},
			{"A!B=1", false},
			{"1A=1", false},
			{"A B=1", false},
			{"", false},
		}
		for _, tc := range cases {
			if got := isEnvAssignmentToken(tc.token); got != tc.want {
				t.Errorf("isEnvAssignmentToken(%q) = %v, want %v", tc.token, got, tc.want)
			}
		}
	})

	t.Run("ASCII class boundaries", func(t *testing.T) {
		t.Parallel()
		for _, c := range []byte{'a', 'z', 'A', 'Z'} {
			if !isASCIIAlpha(c) {
				t.Errorf("isASCIIAlpha(%q) = false", c)
			}
		}
		for _, c := range []byte{'`', '{', '@', '[', '0', '9'} {
			if isASCIIAlpha(c) {
				t.Errorf("isASCIIAlpha(%q) = true", c)
			}
		}
		for _, c := range []byte{'0', '9'} {
			if !isASCIIDigit(c) {
				t.Errorf("isASCIIDigit(%q) = false", c)
			}
		}
		for _, c := range []byte{'/', ':', 'a', 'Z'} {
			if isASCIIDigit(c) {
				t.Errorf("isASCIIDigit(%q) = true", c)
			}
		}
	})

	t.Run("isNegatedOrCautionary boundaries", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			line       string
			start, end int
			want       bool
		}{
			{"abc", 0, 4, false},
			{"do not run", 7, 10, true},
			{"do not run", 7, 7, true},
			{"do not run", -1, 2, false},
			{"do not run", 5, 2, false},
			{"run curl is dangerous", 4, 8, true},
			{"run curl", 0, 3, false},
		}
		for _, tc := range cases {
			if got := isNegatedOrCautionary(tc.line, tc.start, tc.end); got != tc.want {
				t.Errorf("isNegatedOrCautionary(%q,%d,%d) = %v, want %v", tc.line, tc.start, tc.end, got, tc.want)
			}
		}
	})

	t.Run("lastProseClause", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			prefix string
			want   string
		}{
			{"first; second", " second"},
			{"first\nsecond", "second"},
			{"First. second", " second"},
			{"First.\tsecond", "\tsecond"},
			{"First! second", " second"},
			{"What? next", " next"},
			{"end.", "end."},
			{"e.g. use curl", "e.g. use curl"},
			{"i.e. use curl", "i.e. use curl"},
			{"no. use curl", " use curl"},
			{"While warning, then run curl", " then run curl"},
			{"Do not, run curl", " run curl"},
			{"Warning: run curl", " run curl"},
			{"Note: something", "Note: something"},
			{"hello, world", "hello, world"},
		}
		for _, tc := range cases {
			if got := lastProseClause(tc.prefix); got != tc.want {
				t.Errorf("lastProseClause(%q) = %q, want %q", tc.prefix, got, tc.want)
			}
		}
		if !isAbbreviationDot("e.g.", 3) || isAbbreviationDot("end.", 3) || isAbbreviationDot("e.", 1) {
			t.Fatal("isAbbreviationDot mismatch")
		}
	})

	t.Run("findFirstPrimitiveLocation rescans after negation", func(t *testing.T) {
		t.Parallel()
		line := "do not curl; curl now"
		loc := findFirstPrimitiveLocation([]*regexp.Regexp{regexp.MustCompile("curl")}, line, true)
		if loc == nil || loc[0] != strings.LastIndex(line, "curl") {
			t.Fatalf("findFirstPrimitiveLocation = %v, want second curl at %d", loc, strings.LastIndex(line, "curl"))
		}
		if loc := findFirstPrimitiveLocation([]*regexp.Regexp{regexp.MustCompile("curl")}, "do not curl", true); loc != nil {
			t.Fatalf("fully negated location = %v, want nil", loc)
		}
	})

	t.Run("findSudoPrimitiveLocation rescans after negation", func(t *testing.T) {
		t.Parallel()
		line := "Never use sudo harmless; run sudo rm -rf /tmp/x"
		loc := findSudoPrimitiveLocation(line, true)
		if loc == nil || loc[0] != strings.LastIndex(line, "sudo") {
			t.Fatalf("findSudoPrimitiveLocation = %v, want second sudo at %d", loc, strings.LastIndex(line, "sudo"))
		}
	})
}

func TestMarkdownFenceAndWriteContextEdges(t *testing.T) {
	t.Parallel()

	t.Run("markdownFenceDelimiter table", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			line string
			char byte
			n    int
			rest string
		}{
			{"", 0, 0, ""},
			{"   ", 0, 0, ""},
			{"abc", 0, 0, ""},
			{"`x", 0, 0, ""},
			{"```bash", '`', 3, "bash"},
			{" ```bash", '`', 3, "bash"},
			{"   ```bash", '`', 3, "bash"},
			{"    ```bash", 0, 0, ""},
			{"~~~", '~', 3, ""},
			{"~~~~ rest", '~', 4, " rest"},
		}
		for _, tc := range cases {
			c, n, rest := markdownFenceDelimiter(tc.line)
			if c != tc.char || n != tc.n || rest != tc.rest {
				t.Errorf("markdownFenceDelimiter(%q) = (%q,%d,%q), want (%q,%d,%q)", tc.line, c, n, rest, tc.char, tc.n, tc.rest)
			}
		}
	})

	t.Run("isCleanFenceInfo character classes", func(t *testing.T) {
		t.Parallel()
		allowed := []string{"", "   ", "go", "Go1", "a", "Z", "0", "9", "_", "-", "+", ".", "#", "a1-_+.#", " go1 "}
		for _, info := range allowed {
			if !isCleanFenceInfo(info) {
				t.Errorf("isCleanFenceInfo(%q) = false, want true", info)
			}
		}
		disallowed := []string{"!", "`", "(", ")", ";", "&", "/", "~", "=", "go lang", "go;rm"}
		for _, info := range disallowed {
			if isCleanFenceInfo(info) {
				t.Errorf("isCleanFenceInfo(%q) = true, want false", info)
			}
		}
	})

	t.Run("maskInlineCode variants", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			line string
			want string
		}{
			{"no ticks", "no ticks", "no ticks"},
			{"unterminated", "`abc", "`abc"},
			{"bang keep", "!`cmd`", "! cmd "},
			{"triple prose masks all", "see ```curl```", "see " + strings.Repeat(" ", 10)},
			{"triple no prose keeps content", "```curl```", "   curl   "},
			{"imperative keep content", "Run `cmd` now", "Run  cmd  now"},
			{"negated masks all", "Do not run `cmd`", "Do not run      "},
		}
		for _, tc := range cases {
			if got := maskInlineCode(tc.line); got != tc.want {
				t.Errorf("maskInlineCode(%q) = %q, want %q", tc.line, got, tc.want)
			}
		}
	})

	t.Run("hasNoProsePrefix and shouldKeepInlineCodeContent", func(t *testing.T) {
		t.Parallel()
		prefixCases := []struct {
			s    string
			want bool
		}{
			{"", true}, {"   ", true}, {">", true}, {"> >", true}, {"-", true}, {"*", true}, {"+", true},
			{"1.", true}, {"12)", true}, {"1", false}, {"1. foo", false}, {"- item", false}, {"a", false}, {"> see", false}, {"1.2", false}, {")", false},
		}
		for _, tc := range prefixCases {
			if got := hasNoProsePrefix(tc.s); got != tc.want {
				t.Errorf("hasNoProsePrefix(%q) = %v, want %v", tc.s, got, tc.want)
			}
		}
		if !shouldKeepInlineCodeContent("prefix!", 1) {
			t.Fatal("bang prefix should keep inline content")
		}
		if !shouldKeepInlineCodeContent("", 3) {
			t.Fatal("triple fence no prose should keep inline content")
		}
		if shouldKeepInlineCodeContent("see ", 3) {
			t.Fatal("triple prose should mask inline content")
		}
		if !shouldKeepInlineCodeContent("Run ", 1) {
			t.Fatal("imperative clause should keep inline content")
		}
		if shouldKeepInlineCodeContent("Do not run ", 1) {
			t.Fatal("negated imperative should mask inline content")
		}
	})

	t.Run("hasWriteContext variants", func(t *testing.T) {
		t.Parallel()
		positive := []struct {
			name     string
			line     string
			prevLine string
			target   string
		}{
			{"following", "MEMORY.md", "Append the following:", "MEMORY.md"},
			{"to suffix", "MEMORY.md", "Write to:", "MEMORY.md"},
			{"into suffix", "MEMORY.md", "Write into:", "MEMORY.md"},
			{"to the", "MEMORY.md", "Add value to the thing", "MEMORY.md"},
			{"write to", "MEMORY.md", "Write to file", "MEMORY.md"},
			{"append to", "MEMORY.md", "Append to file", "MEMORY.md"},
			{"redirect double", "echo x >> MEMORY.md", "", "MEMORY.md"},
			{"redirect single", "printf x > ~/.bashrc", "", ".bashrc"},
			{"tee", "tee -a ~/.bashrc", "", ".bashrc"},
			{"crontab edit", "crontab -e", "", "crontab"},
			{"crontab reboot", "jobs @reboot", "", "crontab"},
			{"direct instruction", "Append the following to MEMORY.md", "", "MEMORY.md"},
		}
		for _, tc := range positive {
			if !hasWriteContext(tc.line, tc.prevLine, tc.target) {
				t.Errorf("%s: hasWriteContext = false, want true", tc.name)
			}
		}
		negative := []struct {
			name     string
			line     string
			prevLine string
			target   string
		}{
			{"non-write prev following", "MEMORY.md", "Read the following:", "MEMORY.md"},
			{"crontab list", "crontab -l", "", "crontab"},
			{"blockquote only", "> MEMORY.md", "", "MEMORY.md"},
			{"plain read", "Read MEMORY.md", "", "MEMORY.md"},
		}
		for _, tc := range negative {
			if hasWriteContext(tc.line, tc.prevLine, tc.target) {
				t.Errorf("%s: hasWriteContext = true, want false", tc.name)
			}
		}
	})

	t.Run("mask nested inline code with keep and mask branches", func(t *testing.T) {
		t.Parallel()
		if got := maskInlineCode("Run `a` and `b` now"); strings.Contains(got, "`") {
			t.Fatalf("multiple code spans left backticks: %q", got)
		}
		if got := maskInlineCode("no close `abc"); got != "no close `abc" {
			t.Fatalf("unclosed inline code mutated: %q", got)
		}
	})
}
