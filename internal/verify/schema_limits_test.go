package verify

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestReconcileReferenceBudget(t *testing.T) {
	tool := declared("label", "Labels")
	properties := map[string]any{}
	var want []model.UnresolvedDescription
	for i := range 23 {
		name := fmt.Sprintf("label%02d", i)
		properties[name] = map[string]string{"$ref": "#/$defs/label"}
		tool.Parameters = append(tool.Parameters, model.Parameter{Name: name, DescriptionResolved: true, Description: new("Label")})
		// Twenty copies of this 100 kB definition fit in the shared 2 MiB budget.
		if i >= 20 {
			want = append(want, model.UnresolvedDescription{ToolID: tool.ToolID, Field: paramField(name)})
		}
	}
	raw, err := json.Marshal(map[string]any{"properties": properties, "$defs": map[string]any{
		"label": map[string]string{"description": "Label", "$comment": strings.Repeat("x", 100000)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for range 4 {
		scan := staticReport(tool)
		reconcile(t, &scan, advertised("label", "Labels", string(raw)))
		if len(scan.Findings) != 0 || !slices.Equal(scan.Coverage.UnresolvedDescriptions, want) {
			t.Fatalf("findings %v, unresolved %v", scan.Findings, scan.Coverage.UnresolvedDescriptions)
		}
	}
}

func TestUnresolvedLiveParameterProof(t *testing.T) {
	tool := declared("label", "Labels")
	tool.Parameters = []model.Parameter{{Name: "q", DescriptionResolved: true, Description: new("Soft\u00adlabel")}}
	for _, schema := range []string{
		`{"properties":{"q":{"$ref":"#/$defs/missing"}}}`,
		`{"properties":{"q":{"$ref":"#/$defs/A"}},"$defs":{"A":{"$ref":"#/$defs/A"}}}`,
		`{"$ref":"#/$defs/missing"}`,
	} {
		scan := staticReport(tool)
		reconcile(t, &scan, advertised("label", "Labels", schema))
		if len(scan.Findings) != 1 || scan.Findings[0].DynamicStatus != model.Inconclusive ||
			scan.Findings[0].DynamicReason == nil || *scan.Findings[0].DynamicReason != model.DescriptionUnresolved ||
			!slices.Equal(scan.Coverage.UnresolvedDescriptions, []model.UnresolvedDescription{{ToolID: tool.ToolID, Field: paramField("q")}}) {
			t.Fatalf("schema %s: findings %v, gaps %v", schema, scan.Findings, scan.Coverage.UnresolvedDescriptions)
		}
	}
}

func TestEnumLiteralDepth(t *testing.T) {
	for _, tc := range []struct {
		value string
		ok    bool
	}{
		{`{"a":[{"b":{}}]}`, true},
		{`{"a":[{"b":{"c":{}}}]}`, false},
		{strings.Repeat("[", 31) + "1" + strings.Repeat("]", 31), true},
		{strings.Repeat("[", 32) + "1" + strings.Repeat("]", 32), false},
	} {
		schema := `{"required":["v"],"properties":{"v":{"enum":[` + tc.value + `,0]}}}`
		args, err := SynthesizeArgs(json.RawMessage(schema), "", "")
		if !tc.ok {
			if !errors.Is(err, ErrUnsupportedSchema) || args != nil {
				t.Fatalf("over-limit %s accepted: %v, %v", tc.value, args, err)
			}
			continue
		}
		got, marshalErr := json.Marshal(args["v"])
		if err != nil || marshalErr != nil || string(got) != tc.value {
			t.Fatalf("enum %s produced %s (%v, %v)", tc.value, got, err, marshalErr)
		}
	}
}
