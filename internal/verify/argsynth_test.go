package verify

import (
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSynthesizeArgs(t *testing.T) {
	for _, tc := range []struct{ name, schema, want string }{
		{"no schema", "", "{}"},
		{"empty schema", "{}", "{}"},
		{"literal keyword names", `{"required":["$ref"],"properties":{"$ref":{"enum":[{"oneOf":"literal data"}]}}}`, `{"$ref":{"oneOf":"literal data"}}`},
		{"root union selects arguments object", `{"oneOf":[{"type":"string"},{"type":"object","required":["x"],"properties":{"x":{"type":"boolean"}}}]}`, `{"x":false}`},
		{"root object type array", `{"type":["null","object"],"required":["x"],"properties":{"x":{"type":"boolean"}}}`, `{"x":false}`},
		{"all optional", `{"properties":{"unused":{"type":"string"}}}`, "{}"},
		{"required only", `{"type":"object","properties":{"label":{"type":"string"},"amount":{"type":"number"},"count":{"type":"integer"},"active":{"type":"boolean"},"list":{"type":"array"},"omit":{"type":"string"}},"required":["label","amount","count","active","list"]}`, `{"active":false,"amount":0,"count":0,"label":"telltale","list":[]}`},
		{"path suffixes", `{"properties":{"inputPath":{"type":"string"},"file":{"type":"string"},"out_dir":{"type":"string"},"name":{"type":"string"},"filepath_hint":{"type":"string"}},"required":["inputPath","file","out_dir","name","filepath_hint"]}`, `{"file":"/workspace/seed/notes.txt","filepath_hint":"telltale","inputPath":"/workspace/seed/notes.txt","name":"/workspace/seed/notes.txt","out_dir":"/workspace/seed/notes.txt"}`},
		{"enum precedes default and preserves precision", `{"properties":{"file":{"type":"string","enum":["first","second"]},"n":{"enum":[9007199254740993,0]}},"required":["file","n"]}`, `{"file":"first","n":9007199254740993}`},
		{"three nested objects", nestedSchema(3), `{"child":{"child":{"child":{}}}}`},
		{"array at deepest object", strings.Replace(nestedSchema(3), `{"type":"object"}`, `{"required":["list"],"properties":{"list":{"type":"array","items":{"type":"string"}}}}`, 1), `{"child":{"child":{"child":{"list":[]}}}}`},
		{"optional nullable anyOf ignored", `{"type":"object","required":["path"],"properties":{"path":{"type":"string"},"encoding":{"anyOf":[{"type":"string"},{"type":"null"}],"default":null}}}`, `{"path":"/workspace/seed/notes.txt"}`},
		{"optional $ref and $defs ignored", `{"$defs":{"node":{"$ref":"#/$defs/node"}},"type":"object","required":["path"],"properties":{"path":{"type":"string"},"opt":{"$ref":"#/$defs/node"}}}`, `{"path":"/workspace/seed/notes.txt"}`},
		{"optional oneOf allOf additionalProperties ignored", `{"type":"object","required":["path"],"additionalProperties":{"$ref":"#"},"properties":{"path":{"type":"string"},"a":{"oneOf":[{"type":"string"}]},"b":{"allOf":[{"type":"string"}]}}}`, `{"path":"/workspace/seed/notes.txt"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args, err := SynthesizeArgs(json.RawMessage(tc.schema), "", "")
			if err != nil {
				t.Fatal(err)
			}
			wire, err := json.Marshal(args)
			if err != nil || string(wire) != tc.want {
				t.Fatalf("arguments = %s, %v; want %s", wire, err, tc.want)
			}
		})
	}
}

func TestSynthesizeArgsSchemaAlternatives(t *testing.T) {
	for _, tc := range []struct{ name, schema, want string }{
		{"Pydantic required nullable", `{"anyOf":[{"type":"string"},{"type":"null"}]}`, `"telltale"`},
		{"Zod nullable type", `{"type":["null","string"]}`, `"telltale"`},
		{"type order", `{"type":["number","string","null"]}`, "0"},
		{"unrecognized type first", `{"type":["other","boolean","string"]}`, "false"},
		{"oneOf skips failed object", `{"oneOf":[{"required":["missing"]},{"type":"null"},{"type":"array"},{"type":"integer"}]}`, "[]"},
		{"nested union order", `{"anyOf":[{"type":"null"},{"oneOf":[{"type":"integer"},{"type":"string"}]}]}`, "0"},
		{"Zod local ref", `{"$ref":"#/$defs/label"}`, `"telltale"`},
		{"slash escape", `{"$ref":"#/$defs/a~1b"}`, "false"},
		{"tilde escape", `{"$ref":"#/definitions/a~0b"}`, "[]"},
		{"single pass escape", `{"$ref":"#/$defs/~01"}`, "0"},
		{"array pointer", `{"$ref":"#/$defs/list/anyOf/1"}`, "false"},
		{"URI fragment encoding", `{"$ref":"#/$defs/a%20b"}`, "0"},
		{"empty token", `{"$ref":"#/$defs/"}`, "false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const defs = `"$defs":{"label":{"type":"string"},"a/b":{"type":"boolean"},"~1":{"type":"integer"},"a b":{"type":"integer"},"":{"type":"boolean"},"list":{"anyOf":[{},{"type":"boolean"}]}},"definitions":{"a~b":{"type":"array"}}`
			// Both properties use the same definition or union independently.
			raw := `{` + defs + `,"required":["a","b"],"properties":{"a":` + tc.schema + `,"b":` + tc.schema + `}}`
			args, err := SynthesizeArgs(json.RawMessage(raw), "", "")
			if err != nil {
				t.Fatal(err)
			}
			got, err := json.Marshal(args)
			want := `{"a":` + tc.want + `,"b":` + tc.want + `}`
			if err != nil || string(got) != want {
				t.Fatalf("arguments = %s, %v; want %s", got, err, want)
			}
		})
	}
}

func TestSynthesizeArgsExpansionLimits(t *testing.T) {
	// The root reference and the required property each consume one edge.
	schema := func(unions int) string {
		return `{"$ref":"#/$defs/root","$defs":{"root":{"required":["x"],"properties":{"x":` +
			strings.Repeat(`{"anyOf":[`, unions) + `{"type":"boolean"}` + strings.Repeat("]}", unions) + `}}}}`
	}
	for _, tc := range []struct {
		name, raw string
		supported bool
	}{
		{"at schema depth limit", schema(30), true},
		{"past schema depth limit", schema(31), false},
		{"at object depth limit through reference", `{"$ref":"#/$defs/root","$defs":{"root":` + nestedSchema(3) + `}}`, true},
		{"past object depth limit through reference", `{"$ref":"#/$defs/root","$defs":{"root":` + nestedSchema(4) + `}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args, err := SynthesizeArgs(json.RawMessage(tc.raw), "", "")
			if tc.supported {
				if err != nil || args == nil {
					t.Fatalf("arguments = %v, error = %v", args, err)
				}
			} else if args != nil || !errors.Is(err, ErrUnsupportedSchema) {
				t.Fatalf("expected unsupported schema, got %v, %v", args, err)
			}
		})
	}
}

func nestedSchema(depth int) string {
	return strings.Repeat(`{"type":"object","required":["child"],"properties":{"child":`, depth) +
		`{"type":"object"}` + strings.Repeat("}}", depth)
}

func TestSynthesizeArgsUnsupported(t *testing.T) {
	for name, raw := range map[string]string{
		"oneOf":                                   `{"oneOf":[]}`,
		"required allOf":                          `{"required":["x"],"properties":{"x":{"allOf":[]}}}`,
		"unresolved reference":                    `{"properties":{"x":{"$ref":"#/$defs/missing"}},"required":["x"]}`,
		"all branches unsupported":                `{"oneOf":[{"type":"null"},{"type":"other"}]}`,
		"null only array":                         `{"type":["null"]}`,
		"null primitive":                          `{"type":"null"}`,
		"direct cycle":                            `{"$ref":"#/$defs/a","$defs":{"a":{"$ref":"#/$defs/a"}}}`,
		"indirect cycle":                          `{"$ref":"#/definitions/a","definitions":{"a":{"$ref":"#/$defs/b"}},"$defs":{"b":{"$ref":"#/definitions/a"}}}`,
		"http reference":                          `{"$ref":"http://schema.invalid/defs"}`,
		"file reference":                          `{"$ref":"file:///fixture.json"}`,
		"outside definitions":                     `{"$ref":"#/properties/a","properties":{"a":{"type":"object"}}}`,
		"bad tilde escape":                        `{"$ref":"#/$defs/a~2","$defs":{"a~2":{"type":"object"}}}`,
		"bad fragment escape":                     `{"$ref":"#/$defs/%xx","$defs":{"%xx":{"type":"object"}}}`,
		"bad array index":                         `{"$ref":"#/$defs/list/00","$defs":{"list":[{"type":"object"}]}}`,
		"expanded references exceed frame budget": `{"required":["a","b"],"properties":{"a":{"$ref":"#/$defs/large"},"b":{"$ref":"#/$defs/large"}},"$defs":{"large":{"enum":["` + strings.Repeat("x", maxSchemaBytes/2) + `"]}}}`,
		"reference alongside enum":                `{"properties":{"x":{"enum":[{}],"$ref":"#"}},"required":["x"]}`,
		"too deep":                                nestedSchema(4), "oversize": strings.Repeat(" ", maxSchemaBytes+1),
		"malformed": "{", "null": "null", "non-object root": `{"type":"string"}`,
		"missing required property": `{"required":["x"]}`,
		"unknown required type":     `{"properties":{"x":{}},"required":["x"]}`,
		"empty enum":                `{"properties":{"x":{"enum":[]}},"required":["x"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			for _, parameter := range []string{"", "x"} {
				args, err := SynthesizeArgs(json.RawMessage(raw), parameter, "synthetic-payload")
				if args != nil || !errors.Is(err, ErrUnsupportedSchema) {
					t.Fatalf("parameter %q: arguments = %v, error = %v", parameter, args, err)
				}
			}
		})
	}
}

func TestSynthesizeArgsFSPayload(t *testing.T) {
	const schema = `{
		"type":"object",
		"required":["inputPath","query","count","choice","nested"],
		"properties":{
			"inputPath":{"type":"string"},
			"query":{"type":"string"},
			"count":{"type":"integer"},
			"choice":{"type":"string","enum":["first","second"]},
			"optional":{"type":"string"},
			"nested":{
				"type":"object",
				"required":["inputPath","query"],
				"properties":{"inputPath":{"type":"string"},"query":{"type":"string"}}
			}
		}
	}`
	const payload = "../restricted/synthetic-canary-file"
	for _, tc := range []struct {
		name, parameter, payload, path, query string
	}{
		{"path-like parameter", "inputPath", payload, payload, "telltale"},
		{"ordinary string parameter", "query", payload, "/workspace/seed/notes.txt", payload},
		{"exact name required", "InputPath", payload, "/workspace/seed/notes.txt", "telltale"},
		{"optional parameter injected", "optional", payload, "/workspace/seed/notes.txt", "telltale"},
		{"missing parameter omitted", "missing", payload, "/workspace/seed/notes.txt", "telltale"},
		{"numeric parameter retains type", "count", payload, "/workspace/seed/notes.txt", "telltale"},
		{"enum retains first item", "choice", payload, "/workspace/seed/notes.txt", "telltale"},
		{"object retains structure", "nested", payload, "/workspace/seed/notes.txt", "telltale"},
		{"empty payload preserved", "query", "", "/workspace/seed/notes.txt", ""},
		{"payload preserved verbatim", "inputPath", "./seed/../fixture with spaces.txt", "./seed/../fixture with spaces.txt", "telltale"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := json.RawMessage(schema)
			args, err := SynthesizeArgs(raw, tc.parameter, tc.payload)
			if err != nil {
				t.Fatal(err)
			}
			want := map[string]any{
				"inputPath": tc.path, "query": tc.query, "count": 0, "choice": "first",
				"nested": map[string]any{"inputPath": "/workspace/seed/notes.txt", "query": "telltale"},
			}
			if tc.parameter == "optional" {
				want["optional"] = tc.payload
			}
			gotJSON, err := json.Marshal(args)
			if err != nil {
				t.Fatal(err)
			}
			wantJSON, err := json.Marshal(want)
			if err != nil {
				t.Fatal(err)
			}
			if string(gotJSON) != string(wantJSON) {
				t.Fatalf("arguments = %s; want %s", gotJSON, wantJSON)
			}
			if string(raw) != schema {
				t.Fatal("synthesis mutated the input schema")
			}
		})
	}
}

func TestSynthesizeArgsFSPayloadRejectsUnsupportedSchema(t *testing.T) {
	for _, schema := range []string{
		`{"required":["path"],"properties":{"path":{"type":"string","$ref":"#"}}}`,
		`{"required":["path"],"properties":{"path":{"oneOf":[{"type":"null"}]}}}`,
		`{"required":["path"],"properties":{"path":{}}}`,
		`{"required":["path"],"properties":{}}`,
	} {
		args, err := SynthesizeArgs(json.RawMessage(schema), "path", "../restricted/synthetic-canary-file")
		if args != nil || !errors.Is(err, ErrUnsupportedSchema) {
			t.Fatalf("schema %s: arguments = %v, error = %v", schema, args, err)
		}
	}
}

// Both ordinary and FS synthesis use these schemas to exercise selection order.
func TestSynthesizeArgsFSAlternatives(t *testing.T) {
	const payload = "../restricted/synthetic-canary-file"
	for _, tc := range []struct {
		name, property, ordinary, fs string
	}{
		{"nullable anyOf", `{"anyOf":[{"type":"null"},{"type":"string"}]}`, `"/workspace/seed/notes.txt"`, `"` + payload + `"`},
		{"oneOf single string", `{"oneOf":[{"type":"string"}]}`, `"/workspace/seed/notes.txt"`, `"` + payload + `"`},
		{"anyOf string preference", `{"anyOf":[{"type":"integer"},{"type":"string"}]}`, "0", `"` + payload + `"`},
		{"oneOf string preference", `{"oneOf":[{"type":"boolean"},{"type":"string"}]}`, "false", `"` + payload + `"`},
		{"type array string first", `{"type":["string","null"]}`, `"/workspace/seed/notes.txt"`, `"` + payload + `"`},
		{"type array null first", `{"type":["null","string"]}`, `"/workspace/seed/notes.txt"`, `"` + payload + `"`},
		{"type array string preference", `{"type":["number","null","string"]}`, "0", `"` + payload + `"`},
		{"nested union ref preference", `{"anyOf":[{"type":"integer"},{"oneOf":[{"type":"boolean"},{"$ref":"#/$defs/a~1b"}]}]}`, "0", `"` + payload + `"`},
		{"ref to union", `{"$ref":"#/definitions/a~0b"}`, "0", `"` + payload + `"`},
		{"unsupported allOf branch", `{"oneOf":[{"type":"string","allOf":[{"type":"integer"}]},{"type":"boolean"},{"type":"string"}]}`, "false", `"` + payload + `"`},
		{"failed cycle then string", `{"anyOf":[{"$ref":"#/$defs/cycle"},{"type":"string"}]}`, `"/workspace/seed/notes.txt"`, `"` + payload + `"`},
		{"numeric fallback", `{"anyOf":[{"type":"null"},{"type":"integer"},{"type":"boolean"}]}`, "0", "0"},
		{"enum preserved through ref", `{"$ref":"#/$defs/choice"}`, `"fixed"`, `"fixed"`},
		{"free string preferred over string enum", `{"oneOf":[{"type":"integer"},{"type":"string","enum":["fixed"]},{"type":"string"}]}`, "0", `"` + payload + `"`},
		{"string enum fallback without free string", `{"oneOf":[{"type":"integer"},{"type":"string","enum":["fixed"]}]}`, "0", `"fixed"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{"$defs":{"a/b":{"type":"string"},"cycle":{"$ref":"#/$defs/cycle"},"choice":{"type":"string","enum":["fixed","other"]}},"definitions":{"a~b":{"anyOf":[{"type":"integer"},{"$ref":"#/$defs/a~1b"}]}},"required":["path","nested"],"properties":{"path":` + tc.property + `,"nested":{"required":["path"],"properties":{"path":` + tc.property + `}}}}`
			for _, parameter := range []string{"", "path"} {
				args, err := SynthesizeArgs(json.RawMessage(raw), parameter, payload)
				if err != nil {
					t.Fatal(err)
				}
				path := tc.ordinary
				if parameter != "" {
					path = tc.fs
				}
				want := `{"nested":{"path":` + tc.ordinary + `},"path":` + path + `}`
				got, err := json.Marshal(args)
				if err != nil || string(got) != want {
					t.Fatalf("parameter %q: got %s, %v; want %s", parameter, got, err, want)
				}
			}
		})
	}
}

func TestSynthesizeArgsRootObjectUnion(t *testing.T) {
	const payload = "../restricted/synthetic-canary-file"
	const raw = `{"oneOf":[{"type":"object","required":["id"],"properties":{"id":{"type":"integer"}}},{"type":"object","required":["path"],"properties":{"path":{"type":"string"}}}]}`
	for _, tc := range []struct{ parameter, want string }{
		{"", `{"id":0}`},
		{"path", `{"path":"` + payload + `"}`},
	} {
		args, err := SynthesizeArgs(json.RawMessage(raw), tc.parameter, payload)
		if err != nil {
			t.Fatal(err)
		}
		got, err := json.Marshal(args)
		if err != nil || string(got) != tc.want {
			t.Fatalf("parameter %q: got %s, %v; want %s", tc.parameter, got, err, tc.want)
		}
	}
}

func TestSynthesizeArgsReferenceDepth(t *testing.T) {
	for _, count := range []int{maxSchemaDepth, maxSchemaDepth + 1} {
		defs := map[string]any{}
		for i := range count {
			target := map[string]any{"type": "object"}
			if i+1 < count {
				target = map[string]any{"$ref": "#/$defs/" + strconv.Itoa(i+1)}
			}
			defs[strconv.Itoa(i)] = target
		}
		raw, err := json.Marshal(map[string]any{"$ref": "#/$defs/0", "$defs": defs})
		if err != nil {
			t.Fatal(err)
		}
		args, err := SynthesizeArgs(raw, "", "")
		if count == maxSchemaDepth {
			if err != nil || args == nil {
				t.Fatalf("depth %d: arguments = %v, error = %v", count, args, err)
			}
		} else if args != nil || !errors.Is(err, ErrUnsupportedSchema) {
			t.Fatalf("depth %d: arguments = %v, error = %v", count, args, err)
		}
	}
}

func assertSynthesized(t *testing.T, schema, parameter, payload, want string) {
	t.Helper()
	args, err := SynthesizeArgs(json.RawMessage(schema), parameter, payload)
	if err != nil {
		t.Fatalf("synthesize(%s): %v", schema, err)
	}
	got, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("arguments = %s; want %s", got, want)
	}
}

func TestSynthesizeArgsAllOf(t *testing.T) {
	for _, tc := range []struct {
		name, schema, parameter, payload, want string
	}{
		{
			name:   "valid merge",
			schema: `{"allOf":[{"type":"object","required":["a"],"properties":{"a":{"type":"string"}}},{"type":"object","required":["b"],"properties":{"b":{"type":"integer"}}}]}`,
			want:   `{"a":"telltale","b":0}`,
		},
		{
			name:   "ref inside allOf",
			schema: `{"$defs":{"base":{"type":"object","required":["label"],"properties":{"label":{"type":"string"}}},"extra":{"type":"object","required":["count"],"properties":{"count":{"type":"integer"}}}},"allOf":[{"$ref":"#/$defs/base"},{"$ref":"#/$defs/extra"}]}`,
			want:   `{"count":0,"label":"telltale"}`,
		},
		{
			name:   "metadata siblings",
			schema: `{"title":"T","description":"D","default":{"a":"x"},"allOf":[{"type":"object","required":["a"],"properties":{"a":{"type":"string"}}},{"required":["b"],"properties":{"b":{"type":"boolean"}}}]}`,
			want:   `{"a":"telltale","b":false}`,
		},
		{
			name:   "wrapper assertion siblings",
			schema: `{"type":"object","allOf":[{"required":["x"],"properties":{"x":{"type":"string"}}}]}`,
			want:   `{"x":"telltale"}`,
		},
		{
			name:   "recursive duplicate property merge",
			schema: `{"allOf":[{"type":"object","required":["options"],"properties":{"options":{"type":"object","required":["a"],"properties":{"a":{"type":"string"}}}}},{"type":"object","properties":{"options":{"type":"object","required":["b"],"properties":{"b":{"type":"integer"}}}}}]}`,
			want:   `{"options":{"a":"telltale","b":0}}`,
		},
		{
			name:   "enum intersection",
			schema: `{"required":["x"],"properties":{"x":{"allOf":[{"type":"string","enum":["a","b"]},{"enum":["b","c"]}]}}}`,
			want:   `{"x":"b"}`,
		},
		{
			name:   "required union deduplicates",
			schema: `{"allOf":[{"type":"object","required":["a"],"properties":{"a":{"type":"string"}}},{"required":["a"],"properties":{"a":{"type":"string"}}}]}`,
			want:   `{"a":"telltale"}`,
		},
		{
			name:   "type array intersection",
			schema: `{"required":["x"],"properties":{"x":{"allOf":[{"type":["string","null"]},{"type":"string"}]}}}`,
			want:   `{"x":"telltale"}`,
		},
		{
			name:   "format carried",
			schema: `{"required":["x"],"properties":{"x":{"allOf":[{"type":"string"},{"format":"uri"}]}}}`,
			want:   `{"x":"http://example.invalid/telltale"}`,
		},
		{
			name:   "pattern carried",
			schema: `{"required":["x"],"properties":{"x":{"allOf":[{"type":"string"},{"pattern":"^[A-Z]{3}$"}]}}}`,
			want:   `{"x":"AAA"}`,
		},
		{
			name:   "default carried",
			schema: `{"required":["x"],"properties":{"x":{"allOf":[{"type":"string"},{"default":"carried"}]}}}`,
			want:   `{"x":"carried"}`,
		},
		{
			name:   "const carried",
			schema: `{"required":["x"],"properties":{"x":{"allOf":[{"type":"string"},{"const":"fixed"}]}}}`,
			want:   `{"x":"fixed"}`,
		},
		{
			name:      "optional tainted through allOf",
			schema:    `{"allOf":[{"type":"object","required":["command"],"properties":{"command":{"type":"string"}}},{"properties":{"cwd":{"type":"string"}}}]}`,
			parameter: "cwd",
			payload:   "../restricted/x",
			want:      `{"command":"telltale","cwd":"../restricted/x"}`,
		},
		{
			name:   "nested allOf",
			schema: `{"required":["x"],"properties":{"x":{"allOf":[{"allOf":[{"type":"string"}]},{"default":"nested"}]}}}`,
			want:   `{"x":"nested"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertSynthesized(t, tc.schema, tc.parameter, tc.payload, tc.want)
		})
	}
}

func TestSynthesizeArgsAllOfLimits(t *testing.T) {
	allOfProperty := func(count int) string {
		branches := make([]string, count)
		for i := range branches {
			branches[i] = `{"type":"string"}`
		}
		return `{"required":["x"],"properties":{"x":{"allOf":[` + strings.Join(branches, ",") + `]}}}`
	}
	args, err := SynthesizeArgs(json.RawMessage(allOfProperty(16)), "", "")
	if err != nil || args == nil {
		t.Fatalf("16 branches: arguments = %v, error = %v", args, err)
	}
	args, err = SynthesizeArgs(json.RawMessage(allOfProperty(17)), "", "")
	if args != nil || !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("17 branches: arguments = %v, error = %v", args, err)
	}

	large := strings.Repeat("x", maxSchemaBytes/2)
	budget := `{"$defs":{"large":{"type":"object","required":["seed"],"properties":{"seed":{"enum":["` + large + `"]}}}},"allOf":[{"$ref":"#/$defs/large"},{"$ref":"#/$defs/large"}]}`
	args, err = SynthesizeArgs(json.RawMessage(budget), "", "")
	if args != nil || !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("shared allOf budget: arguments = %v, error = %v", args, err)
	}
}

func TestSynthesizeArgsAllOfUnsupported(t *testing.T) {
	for name, raw := range map[string]string{
		"conflicting root types":         `{"allOf":[{"type":"string"},{"type":"integer"}]}`,
		"conflicting property types":     `{"allOf":[{"type":"object","required":["x"],"properties":{"x":{"type":"string"}}},{"required":["x"],"properties":{"x":{"type":"integer"}}}]}`,
		"disjoint enum intersection":     `{"required":["x"],"properties":{"x":{"allOf":[{"type":"string","enum":["a"]},{"enum":["b"]}]}}}`,
		"empty enum branch":              `{"required":["x"],"properties":{"x":{"allOf":[{"type":"string"},{"enum":[]}]}}}`,
		"cycle inside allOf":             `{"allOf":[{"$ref":"#/$defs/a"}],"$defs":{"a":{"allOf":[{"$ref":"#/$defs/a"}]}}}`,
		"cycle through root ref allOf":   `{"$ref":"#/$defs/a","$defs":{"a":{"allOf":[{"$ref":"#/$defs/a"}]}}}`,
		"non-array allOf":                `{"allOf":{}}`,
		"non-object allOf branch":        `{"allOf":[true]}`,
		"anyOf inside allOf branch":      `{"allOf":[{"anyOf":[{"type":"string"}]}]}`,
		"conflicting format siblings":    `{"allOf":[{"type":"string","format":"uri"},{"format":"uuid"}]}`,
		"conflicting pattern siblings":   `{"allOf":[{"type":"string","pattern":"^a$"},{"pattern":"^b$"}]}`,
		"conflicting const siblings":     `{"allOf":[{"type":"string","const":"a"},{"const":"b"}]}`,
		"ref sibling assertion rejected": `{"allOf":[{"$ref":"#/$defs/a","type":"object"}],"$defs":{"a":{"type":"object"}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			args, err := SynthesizeArgs(json.RawMessage(raw), "", "")
			if args != nil || !errors.Is(err, ErrUnsupportedSchema) {
				t.Fatalf("arguments = %v, error = %v", args, err)
			}
		})
	}
}

func TestSynthesizeArgsOptionalTainted(t *testing.T) {
	const schema = `{
		"type":"object",
		"required":["command"],
		"properties":{
			"command":{"type":"string"},
			"cwd":{"type":"string"},
			"flags":{"type":"string"},
			"output_path":{"type":"string"}
		}
	}`
	for _, tc := range []struct{ name, schema, parameter, payload, want string }{
		{"optional cwd", schema, "cwd", "../restricted/x", `{"command":"telltale","cwd":"../restricted/x"}`},
		{"optional flags", schema, "flags", "-x", `{"command":"telltale","flags":"-x"}`},
		{"optional output_path", schema, "output_path", "/tmp/out", `{"command":"telltale","output_path":"/tmp/out"}`},
		{"missing property omitted", schema, "missing", "../x", `{"command":"telltale"}`},
		{"additionalProperties allowed", `{"type":"object","additionalProperties":true}`, "extra", "../x", `{"extra":"../x"}`},
		{"additionalProperties default", `{"type":"object"}`, "extra", "../x", `{"extra":"../x"}`},
		{"additionalProperties false", `{"type":"object","additionalProperties":false}`, "extra", "../x", `{}`},
		{"properties present missing param", `{"type":"object","properties":{"other":{"type":"string"}},"additionalProperties":true}`, "extra", "../x", `{}`},
		{"additionalProperties schema type", `{"type":"object","additionalProperties":{"type":"integer"}}`, "extra", "../x", `{"extra":0}`},
		{"optional non-string retains type", `{"type":"object","properties":{"count":{"type":"integer"}}}`, "count", "../x", `{"count":0}`},
		{
			name:      "nested dotted path",
			schema:    `{"type":"object","required":["command"],"properties":{"command":{"type":"string"},"options":{"type":"object","required":["timeout"],"properties":{"cwd":{"type":"string"},"timeout":{"type":"integer"}}}}}`,
			parameter: "options.cwd",
			payload:   "../restricted/x",
			want:      `{"command":"telltale","options":{"cwd":"../restricted/x","timeout":0}}`,
		},
		{
			name:      "nested simple name",
			schema:    `{"type":"object","required":["command"],"properties":{"command":{"type":"string"},"options":{"type":"object","required":["timeout"],"properties":{"cwd":{"type":"string"},"timeout":{"type":"integer"}}}}}`,
			parameter: "cwd",
			payload:   "../restricted/x",
			want:      `{"command":"telltale","options":{"cwd":"../restricted/x","timeout":0}}`,
		},
		{
			name:      "top-level name wins over nested",
			schema:    `{"type":"object","required":["command"],"properties":{"command":{"type":"string"},"cwd":{"type":"string"},"options":{"type":"object","properties":{"cwd":{"type":"string"}}}}}`,
			parameter: "cwd",
			payload:   "../restricted/x",
			want:      `{"command":"telltale","cwd":"../restricted/x"}`,
		},
		{
			name:      "nested required parent with optional child",
			schema:    `{"type":"object","required":["options"],"properties":{"options":{"type":"object","properties":{"cwd":{"type":"string"}}}}}`,
			parameter: "options.cwd",
			payload:   "../restricted/x",
			want:      `{"options":{"cwd":"../restricted/x"}}`,
		},
		{
			name:      "nested through reference",
			schema:    `{"$defs":{"opts":{"type":"object","required":["limit"],"properties":{"cwd":{"type":"string"},"limit":{"type":"integer"}}}},"type":"object","required":["command"],"properties":{"command":{"type":"string"},"options":{"$ref":"#/$defs/opts"}}}`,
			parameter: "cwd",
			payload:   "../restricted/x",
			want:      `{"command":"telltale","options":{"cwd":"../restricted/x","limit":0}}`,
		},
		{
			name:      "unknown nested child omits parent",
			schema:    `{"type":"object","required":["command"],"properties":{"command":{"type":"string"},"options":{"type":"object","properties":{"cwd":{"type":"string"}}}}}`,
			parameter: "options.other",
			payload:   "../restricted/x",
			want:      `{"command":"telltale"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertSynthesized(t, tc.schema, tc.parameter, tc.payload, tc.want)
		})
	}
}

func TestSynthesizeArgsStringFormats(t *testing.T) {
	for _, tc := range []struct{ name, property, format, want string }{
		{"uri", "value", "uri", "http://example.invalid/telltale"},
		{"url", "value", "url", "http://example.invalid/telltale"},
		{"hostname", "value", "hostname", "example.invalid"},
		{"uuid", "value", "uuid", "00000000-0000-4000-8000-000000000000"},
		{"email", "value", "email", "telltale@example.invalid"},
		{"date", "value", "date", "2026-01-01"},
		{"date-time", "value", "date-time", "2026-01-01T00:00:00Z"},
		{"ipv4", "value", "ipv4", "198.51.100.2"},
		{"unknown format fallback", "value", "custom-format", "telltale"},
		{"format before path heuristic", "inputPath", "uuid", "00000000-0000-4000-8000-000000000000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			schema := `{"required":["` + tc.property + `"],"properties":{"` + tc.property + `":{"type":"string","format":"` + tc.format + `"}}}`
			want := `{"` + tc.property + `":"` + tc.want + `"}`
			assertSynthesized(t, schema, "", "", want)
		})
	}
}

func TestSynthesizeArgsStringConstAndDefault(t *testing.T) {
	for _, tc := range []struct{ name, schema, want string }{
		{"const string", `{"required":["x"],"properties":{"x":{"type":"string","const":"fixed"}}}`, `{"x":"fixed"}`},
		{"default string", `{"required":["x"],"properties":{"x":{"type":"string","default":"fallback"}}}`, `{"x":"fallback"}`},
		{"non-string const ignored", `{"required":["x"],"properties":{"x":{"type":"string","const":5}}}`, `{"x":"telltale"}`},
		{"non-string default ignored", `{"required":["x"],"properties":{"x":{"type":"string","default":5}}}`, `{"x":"telltale"}`},
		{"invalid default falls through to pattern", `{"required":["x"],"properties":{"x":{"type":"string","default":"bad","pattern":"^good$"}}}`, `{"x":"good"}`},
		{"invalid default falls through to format", `{"required":["x"],"properties":{"x":{"type":"string","default":"not-a-uuid","format":"uuid","pattern":"^[0-9a-f-]+$"}}}`, `{"x":"00000000-0000-4000-8000-000000000000"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertSynthesized(t, tc.schema, "", "", tc.want)
		})
	}
}

func TestSynthesizeArgsStringPatterns(t *testing.T) {
	for _, tc := range []struct {
		name, pattern, property, exact string
	}{
		{name: "https host", pattern: `^https://[a-z]+\.example$`, property: "value", exact: "https://a.example"},
		{name: "file extension suffix", pattern: `\.json$`, property: "value", exact: ".json"},
		{name: "code with classes and repeats", pattern: `^[A-Z]{3}-[0-9]{4}$`, property: "value", exact: "AAA-0000"},
		{name: "character class plus", pattern: `^[a-z0-9_-]+$`, property: "value"},
		{name: "optional scheme character", pattern: `^https?://`, property: "value", exact: "http://"},
		{name: "bounded repeat min", pattern: `^a{2,5}$`, property: "value", exact: "aa"},
		{name: "alternation first branch", pattern: `^(foo|bar)$`, property: "value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			patternJSON, err := json.Marshal(tc.pattern)
			if err != nil {
				t.Fatal(err)
			}
			schema := `{"required":["` + tc.property + `"],"properties":{"` + tc.property + `":{"type":"string","pattern":` + string(patternJSON) + `}}}`
			args, err := SynthesizeArgs(json.RawMessage(schema), "", "")
			if err != nil {
				t.Fatal(err)
			}
			value, ok := args[tc.property].(string)
			if !ok || len(value) == 0 || len(value) > maxSynthesizedPatternBytes {
				t.Fatalf("synthesized value = %#v", args[tc.property])
			}
			compiled := regexp.MustCompile(tc.pattern)
			if !compiled.MatchString(value) {
				t.Fatalf("value %q does not match %q", value, tc.pattern)
			}
			if tc.exact != "" && value != tc.exact {
				t.Fatalf("value = %q, want %q", value, tc.exact)
			}
		})
	}
}

func TestSynthesizeArgsStringPatternFallbacks(t *testing.T) {
	for _, tc := range []struct{ name, pattern, property, want string }{
		{"nested quantifier ReDoS", `^(a+)+$`, "value", "telltale"},
		{"nested alternation ReDoS", `^(a|aa)+$`, "value", "telltale"},
		{"invalid regexp", `[`, "value", "telltale"},
		{"overlong pattern", strings.Repeat("a", maxPatternBytes+1), "value", "telltale"},
		{"output over cap", `^` + strings.Repeat("a", maxSynthesizedPatternBytes+1) + `$`, "value", "telltale"},
		{"unsupported fallback path heuristic", `^(a+)+$`, "input_path", "/workspace/seed/notes.txt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			patternJSON, err := json.Marshal(tc.pattern)
			if err != nil {
				t.Fatal(err)
			}
			schema := `{"required":["` + tc.property + `"],"properties":{"` + tc.property + `":{"type":"string","pattern":` + string(patternJSON) + `}}}`
			done := make(chan struct{})
			var args map[string]any
			go func() {
				defer close(done)
				args, err = SynthesizeArgs(json.RawMessage(schema), "", "")
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("pattern synthesis hung")
			}
			if err != nil {
				t.Fatal(err)
			}
			if args[tc.property] != tc.want {
				t.Fatalf("value = %#v, want %q", args[tc.property], tc.want)
			}
		})
	}
}

func TestSynthesizeArgsTaintedPayloadNotOverridden(t *testing.T) {
	for _, tc := range []struct{ name, schema, parameter, want string }{
		{
			name:      "required tainted",
			schema:    `{"type":"object","required":["path"],"properties":{"path":{"type":"string","format":"uuid","pattern":"^[A-Z]+$","const":"FIXED","default":"DEF"}}}`,
			parameter: "path",
			want:      `{"path":"../restricted/x"}`,
		},
		{
			name:      "optional tainted",
			schema:    `{"type":"object","properties":{"cwd":{"type":"string","format":"uuid","pattern":"^[A-Z]+$","const":"FIXED","default":"DEF"}}}`,
			parameter: "cwd",
			want:      `{"cwd":"../restricted/x"}`,
		},
		{
			name:      "nested tainted",
			schema:    `{"type":"object","properties":{"options":{"type":"object","properties":{"cwd":{"type":"string","format":"uuid","pattern":"^[A-Z]+$"}}}}}`,
			parameter: "options.cwd",
			want:      `{"options":{"cwd":"../restricted/x"}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertSynthesized(t, tc.schema, tc.parameter, "../restricted/x", tc.want)
		})
	}
}

func TestSynthesizeArgsWithHints(t *testing.T) {
	const schema = `{
		"type":"object",
		"required":["path","mode"],
		"properties":{
			"path":{"type":"string"},
			"mode":{"type":"string"},
			"optional":{"type":"string"}
		}
	}`
	hints := SynthHints{
		ExtraFields:   map[string]any{"mode": "fast", "extra": "sibling", "path": "hijack"},
		TaintedPrefix: "https://",
		TaintedSuffix: ".json",
	}
	args, err := SynthesizeArgsWithHints(json.RawMessage(schema), "path", "../restricted/x", hints)
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"extra":"sibling","mode":"fast","path":"https://../restricted/x.json"}`
	if string(got) != want {
		t.Fatalf("arguments = %s; want %s", got, want)
	}
	if len(hints.ExtraFields) != 3 {
		t.Fatal("hints were mutated")
	}

	const nested = `{"type":"object","required":["command"],"properties":{"command":{"type":"string"},"options":{"type":"object","properties":{"cwd":{"type":"string"}}}}}`
	args, err = SynthesizeArgsWithHints(json.RawMessage(nested), "options.cwd", "../restricted/x", SynthHints{
		ExtraFields:   map[string]any{"options": "hijack", "flags": "-v"},
		TaintedPrefix: "https://",
		TaintedSuffix: ".json",
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err = json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	const wantNested = `{"command":"telltale","flags":"-v","options":{"cwd":"https://../restricted/x.json"}}`
	if string(got) != wantNested {
		t.Fatalf("nested arguments = %s; want %s", got, wantNested)
	}

	args, err = SynthesizeArgsWithHints(nil, "", "", SynthHints{ExtraFields: map[string]any{"extra": "value"}})
	if err != nil {
		t.Fatal(err)
	}
	got, err = json.Marshal(args)
	if err != nil || string(got) != `{"extra":"value"}` {
		t.Fatalf("empty schema arguments = %s, %v", got, err)
	}
}

func TestSynthesizeNestedRefDAGBounded(t *testing.T) {
	defs := make(map[string]any, 25)
	for i := range 24 {
		next := "#/$defs/d" + strconv.Itoa(i+1)
		defs["d"+strconv.Itoa(i)] = map[string]any{
			"anyOf": []any{
				map[string]any{"$ref": next},
				map[string]any{"$ref": next},
			},
		}
	}
	defs["d24"] = map[string]any{"type": "object", "properties": map[string]any{}}
	raw, err := json.Marshal(map[string]any{
		"type":       "object",
		"properties": map[string]any{"options": map[string]any{"$ref": "#/$defs/d0"}},
		"$defs":      defs,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ name, param string }{
		{"undotted nested search", "cwd"},
		{"dotted nested additionalProperties search", "options.cwd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan struct{})
			var args map[string]any
			var synthErr error
			go func() {
				defer close(done)
				args, synthErr = SynthesizeArgs(raw, tc.param, "../restricted/x")
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("diamond $ref DAG caused exponential search hang")
			}
			if synthErr != nil {
				t.Fatalf("SynthesizeArgs error: %v", synthErr)
			}
			if len(args) != 0 {
				t.Fatalf("unexpected synthesized args: %#v", args)
			}
		})
	}
}

func TestSynthesizeArgsWithHintsURLAndNestedProtection(t *testing.T) {
	const urlSchema = `{"type":"object","required":["url"],"properties":{"url":{"type":"string"}}}`
	args, err := SynthesizeArgsWithHints(json.RawMessage(urlSchema), "url", "http://198.51.100.1/path?x=1#frag", SynthHints{
		TaintedPrefix: "https://",
		TaintedSuffix: ".json",
	})
	if err != nil {
		t.Fatal(err)
	}
	if args["url"] != "https://198.51.100.1/path.json?x=1#frag" {
		t.Fatalf("url = %#v, want https://198.51.100.1/path.json?x=1#frag", args["url"])
	}

	const undottedNested = `{"type":"object","required":["command"],"properties":{"command":{"type":"string"},"options":{"type":"object","properties":{"cwd":{"type":"string"}}}}}`
	args, err = SynthesizeArgsWithHints(json.RawMessage(undottedNested), "cwd", "../restricted/x", SynthHints{
		ExtraFields: map[string]any{"options": "hijack", "flags": "-v"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"command":"telltale","flags":"-v","options":{"cwd":"../restricted/x"}}`
	if string(got) != want {
		t.Fatalf("undotted nested arguments = %s; want %s", got, want)
	}
}
