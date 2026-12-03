package verify

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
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
		{"optional parameter omitted", "optional", payload, "/workspace/seed/notes.txt", "telltale"},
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
		{"unsupported string branch", `{"oneOf":[{"type":"string","allOf":[]},{"type":"boolean"},{"type":"string"}]}`, "false", `"` + payload + `"`},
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
