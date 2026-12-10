package rules

import "github.com/Timatoot/telltale/internal/model"

const traversalWrite = "FS-PATH-TRAVERSAL-WRITE"

var writeRule = rule{model.FamilyFilesystemEscape, model.High,
	"Input reaches a filesystem write", "An MCP parameter flows into a filesystem write path.",
	"Confine the resolved destination to the intended workspace before writing.", []string{"CWE-22"}}

const traversalDelete = "FS-PATH-TRAVERSAL-DELETE"

var deleteRule = rule{model.FamilyFilesystemEscape, model.High,
	"Input reaches a filesystem deletion", "An MCP parameter flows into a filesystem deletion path.",
	"Confine the resolved path to the intended workspace before deletion.", []string{"CWE-22"}}

const weakPathGuard = "FS-WEAK-PATH-GUARD"

var weakGuardRule = rule{model.FamilyFilesystemEscape, model.Medium,
	"Path guard does not enforce symlink-safe confinement", "An MCP parameter passes through an incomplete or lexical-only path confinement guard.",
	"Canonicalize both the workspace root and candidate path with realpath/Path.resolve and verify component-aware confinement before filesystem access.", []string{"CWE-22", "CWE-59"}}
