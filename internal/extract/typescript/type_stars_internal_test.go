package typescript

import "testing"

func TestResolveTypeExportTypeStars(t *testing.T) {
	idx := moduleIndex{
		"types.ts": {
			typeExports: map[string]typeExport{"TypeStarServer": {ctor: constructor}},
		},
		"other.ts": {
			typeExports: map[string]typeExport{"TypeStarServer": {ctor: lowConstructor}},
		},
		"type_barrel.ts": {
			typeStars: []string{"types.ts"},
		},
		"dual_barrel.ts": {
			stars:     []string{"types.ts"},
			typeStars: []string{"types.ts"},
		},
		"ambig_barrel.ts": {
			typeStars: []string{"types.ts", "other.ts"},
		},
	}
	budget := 1000
	if got := resolveTypeExport(idx, importRef{file: "type_barrel.ts", name: "TypeStarServer"}, &budget); got != constructor {
		t.Fatalf("type_barrel.ts resolved %v, want %v", got, constructor)
	}
	if got := resolveTypeExport(idx, importRef{file: "dual_barrel.ts", name: "TypeStarServer"}, &budget); got != constructor {
		t.Fatalf("dual_barrel.ts resolved %v, want %v", got, constructor)
	}
	if got := resolveTypeExport(idx, importRef{file: "ambig_barrel.ts", name: "TypeStarServer"}, &budget); got != unknown {
		t.Fatalf("ambig_barrel.ts resolved %v, want unknown", got)
	}
}
