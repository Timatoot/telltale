//go:build staticacceptance

package opengrep

import "testing"

func isFSPathRule(id string) bool {
	switch id {
	case "fs-read", "fs-write-taint", "fs-delete-taint", "fs-weak-guard":
		return true
	default:
		return false
	}
}

func TestFSSanitizersPython(t *testing.T) {
	safe := map[string]string{
		"safe_int_coercion.py": `import os
from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-safe")
BASE = Path("/srv/data").resolve()


@mcp.tool()
def read_entry(index: str) -> str:
    bucket = str(int(index))
    target = BASE / bucket / "entry.json"
    return target.read_text(encoding="utf-8")


@mcp.tool()
def write_entry(index: str, content: str) -> str:
    bucket = str(int(index))
    target = os.path.join(str(BASE), bucket, "entry.txt")
    Path(target).write_text(content, encoding="utf-8")
    return "ok"


@mcp.tool()
def delete_entry(index: str) -> str:
    bucket = str(int(index))
    target = Path("/srv/data") / bucket / "entry.txt"
    target.unlink(missing_ok=True)
    return "ok"


@mcp.tool()
def numeric_forms(index: str, ratio: str, text: str) -> str:
    a = BASE / str(float(ratio))
    b = BASE / str(bool(index))
    c = BASE / str(len(text))
    return a.read_text(encoding="utf-8") + b.read_text(encoding="utf-8") + c.read_text(encoding="utf-8")
`,
		"safe_resolve_is_relative.py": `from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-safe")
BASE = Path("/srv/base").resolve()


@mcp.tool()
def read_doc(p: str) -> str:
    candidate = (BASE / p).resolve()
    if not candidate.is_relative_to(BASE):
        raise ValueError("outside")
    return candidate.read_text(encoding="utf-8")


@mcp.tool()
def read_doc_strict(p: str) -> str:
    candidate = (BASE / p).resolve(strict=True)
    if not candidate.is_relative_to(BASE):
        raise ValueError("outside")
    return candidate.read_text(encoding="utf-8")


@mcp.tool()
def read_doc_resolved_base(p: str) -> str:
    candidate = Path(p).resolve()
    if not candidate.is_relative_to(BASE.resolve()):
        raise ValueError("outside")
    return candidate.read_text(encoding="utf-8")


@mcp.tool()
def write_doc(p: str, content: str) -> str:
    candidate = (BASE / p).resolve()
    if not candidate.is_relative_to(BASE):
        raise ValueError("outside")
    candidate.write_text(content, encoding="utf-8")
    return "ok"


@mcp.tool()
def delete_doc(p: str) -> str:
    candidate = (BASE / p).resolve()
    if not candidate.is_relative_to(BASE):
        raise ValueError("outside")
    candidate.unlink(missing_ok=True)
    return "ok"


@mcp.tool()
def delete_doc_relative(p: str) -> str:
    candidate = (BASE / p).resolve()
    try:
        candidate.relative_to(BASE)
    except ValueError:
        raise
    candidate.unlink(missing_ok=True)
    return "ok"
`,
		"safe_realpath_commonpath.py": `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-safe")
BASE = "/srv/base"


@mcp.tool()
def read_real(p: str) -> str:
    base_real = os.path.realpath(BASE)
    real = os.path.realpath(os.path.join(base_real, p))
    if os.path.commonpath([base_real, real]) == base_real:
        return open(real, encoding="utf-8").read()
    raise ValueError("outside")


@mcp.tool()
def read_real_startswith(p: str) -> str:
    base = os.path.realpath("/srv/base")
    target = os.path.realpath(os.path.join(base, p))
    if not target.startswith(base + os.sep):
        raise ValueError("outside")
    return open(target, encoding="utf-8").read()


@mcp.tool()
def read_real_fstring_startswith(p: str) -> str:
    base = os.path.realpath("/srv/base")
    target = os.path.realpath(os.path.join(base, p))
    if not target.startswith(f"{base}/"):
        raise ValueError("outside")
    return open(target, encoding="utf-8").read()
`,
		"safe_allowlist_mapping.py": `from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-safe")
BASE = Path("/srv/base")
ALLOWED_NAMES = ("a.txt", "b.txt")
PATHS = {"alpha": "alpha.txt", "beta": "beta.txt"}


@mcp.tool()
def read_allowlisted(name: str) -> str:
    if name not in ALLOWED_NAMES:
        raise ValueError("not allowed")
    return (BASE / name).read_text(encoding="utf-8")


@mcp.tool()
def read_inline_tuple(name: str) -> str:
    if name in ("a.txt", "b.txt"):
        return (BASE / name).read_text(encoding="utf-8")
    raise ValueError("not allowed")


@mcp.tool()
def read_mapped(key: str) -> str:
    target = PATHS.get(key, "alpha.txt")
    return (BASE / target).read_text(encoding="utf-8")


@mcp.tool()
def read_mapped_subscript(key: str) -> str:
    target = PATHS[key]
    return (BASE / target).read_text(encoding="utf-8")


@mcp.tool()
def write_mapped(key: str, content: str) -> str:
    target = PATHS.get(key, "alpha.txt")
    (BASE / target).write_text(content, encoding="utf-8")
    return "ok"
`,
		"safe_basename.py": `import os
import re
from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-safe")
BASE = Path("/srv/base")


@mcp.tool()
def write_recovery(name: str, content: str) -> str:
    target = BASE / f"{os.path.basename(name)}.txt"
    target.write_text(content, encoding="utf-8")
    return "ok"


@mcp.tool()
def read_prefixed(name: str) -> str:
    target = BASE / f"prefix_{os.path.basename(name)}"
    return target.read_text(encoding="utf-8")


@mcp.tool()
def delete_checked_basename(name: str) -> str:
    base = os.path.basename(name)
    if base in ("..", "."):
        raise ValueError("bad basename")
    target = BASE / base
    target.unlink(missing_ok=True)
    return "ok"


@mcp.tool()
def export_record(record_id: str, content: str) -> str:
    name = Path(record_id).name
    if name in ("..", "."):
        raise ValueError("bad record name")
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", name)
    dest = BASE / f"record_{safe_name}.txt"
    dest.write_text(content, encoding="utf-8")
    return dest.name


@mcp.tool()
def read_path_name_json(name: str) -> str:
    target = BASE / f"{Path(name).name}.json"
    return target.read_text(encoding="utf-8")


@mcp.tool()
def read_path_name_checked(name: str) -> str:
    base = Path(name).name
    if base in ("..", "."):
        raise ValueError("bad path name")
    return (BASE / base).read_text(encoding="utf-8")
`,
	}

	negative := map[string]struct {
		src   string
		rules []string
	}{
		"neg_prefix_confusion.py": {
			src: `from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-negative")
BASE = Path("/srv/base").resolve()


@mcp.tool()
def read_doc(p: str) -> str:
    resolved = (BASE / p).resolve()
    if str(resolved).startswith(str(BASE)):
        return resolved.read_text(encoding="utf-8")
    raise ValueError("outside")
`,
			rules: []string{"fs-read"},
		},
		"neg_lexical_only_guard.py": {
			src: `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-negative")
BASE = "/srv/base"


@mcp.tool()
def read_doc(p: str) -> str:
    resolved = os.path.abspath(os.path.join(BASE, p))
    if not resolved.startswith(BASE + os.sep):
        raise ValueError("outside")
    return open(resolved, encoding="utf-8").read()
`,
			rules: []string{"fs-weak-guard", "fs-read"},
		},
		"neg_bare_basename.py": {
			src: `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-negative")
BASE = "/srv/base"


@mcp.tool()
def read_doc(p: str) -> str:
    return open(os.path.join(BASE, os.path.basename(p)), encoding="utf-8").read()
`,
			rules: []string{"fs-read"},
		},
		"neg_substring_allowlist.py": {
			src: `from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-negative")
BASE = Path("/srv/base")


@mcp.tool()
def read_doc(name: str) -> str:
    if name not in "a.txt,b.txt":
        raise ValueError("not allowed")
    return (BASE / name).read_text(encoding="utf-8")
`,
			rules: []string{"fs-read"},
		},
		"neg_tainted_dict_default.py": {
			src: `from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-negative")
BASE = Path("/srv/base")
PATHS = {"alpha": "alpha.txt", "beta": "beta.txt"}


@mcp.tool()
def read_doc(k: str) -> str:
    target = PATHS.get(k, k)
    return (BASE / target).read_text(encoding="utf-8")
`,
			rules: []string{"fs-read"},
		},
		"neg_mutable_allowlist.py": {
			src: `from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-negative")
BASE = Path("/srv/base")


@mcp.tool()
def read_doc(name: str) -> str:
    allowed = {"a.txt"}
    allowed.add(name)
    if name not in allowed:
        raise ValueError("not allowed")
    return (BASE / name).read_text(encoding="utf-8")
`,
			rules: []string{"fs-read"},
		},
		"neg_mutated_dict.py": {
			src: `from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-negative")
BASE = Path("/srv/base")
PATHS = {"alpha": "alpha.txt", "beta": "beta.txt"}


@mcp.tool()
def read_doc(k: str) -> str:
    PATHS["alpha"] = k
    target = PATHS["alpha"]
    return (BASE / target).read_text(encoding="utf-8")
`,
			rules: []string{"fs-read"},
		},
		"neg_untrusted_guard_root.py": {
			src: `from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-negative")


@mcp.tool()
def read_doc(p: str, root: str) -> str:
    base = Path(root).resolve()
    candidate = (base / p).resolve()
    if not candidate.is_relative_to(base):
        raise ValueError("outside")
    return candidate.read_text(encoding="utf-8")
`,
			rules: []string{"fs-read"},
		},
		"neg_relative_to_swallowed.py": {
			src: `from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-negative")
BASE = Path("/srv/base").resolve()


@mcp.tool()
def read_doc(p: str) -> str:
    candidate = (BASE / p).resolve()
    try:
        candidate.relative_to(BASE)
    except ValueError:
        pass
    return candidate.read_text(encoding="utf-8")
`,
			rules: []string{"fs-read"},
		},
		"neg_bare_path_name.py": {
			src: `from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-negative")
BASE = Path("/srv/base")


@mcp.tool()
def read_doc(user: str) -> str:
    return open(BASE / Path(user).name).read()
`,
			rules: []string{"fs-read"},
		},
		"neg_bare_pathlib_name.py": {
			src: `import pathlib
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-negative")
BASE = pathlib.Path("/srv/base")


@mcp.tool()
def read_doc(user: str) -> str:
    return open(BASE / pathlib.Path(user).name).read()
`,
			rules: []string{"fs-read"},
		},
		"neg_basename_compound_affix.py": {
			src: `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-negative")
BASE = "/srv/base"


@mcp.tool()
def read_doc(a: str, b: str) -> str:
    return open(os.path.join(BASE, f"prefix_{os.path.basename(a) + str(b)}")).read()
`,
			rules: []string{"fs-read"},
		},
		"neg_basename_dot_prefix_affix.py": {
			src: `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-negative")
BASE = "/srv/base"


@mcp.tool()
def read_doc(name: str) -> str:
    return open(os.path.join(BASE, f".{os.path.basename(name)}")).read()
`,
			rules: []string{"fs-read"},
		},
		"neg_basename_dot_suffix_affix.py": {
			src: `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-negative")
BASE = "/srv/base"


@mcp.tool()
def read_doc(name: str) -> str:
    return open(os.path.join(BASE, f"{os.path.basename(name)}.")).read()
`,
			rules: []string{"fs-read"},
		},
	}

	files := make(map[string]string, len(safe)+len(negative))
	for name, src := range safe {
		files[name] = src
	}
	for name, tc := range negative {
		files[name] = tc.src
	}

	hits := make(map[string]map[string]int)
	for _, match := range scanSinkFixtures(t, files) {
		if match.RuleID == "" {
			t.Fatalf("blank rule ID in match: %+v", match)
		}
		if !isFSPathRule(match.RuleID) {
			continue
		}
		if hits[match.Span.Path] == nil {
			hits[match.Span.Path] = make(map[string]int)
		}
		hits[match.Span.Path][match.RuleID]++
	}

	for name := range safe {
		if len(hits[name]) != 0 {
			t.Errorf("%s: unexpected filesystem findings: %v", name, hits[name])
		}
	}
	for name, tc := range negative {
		for _, want := range tc.rules {
			if hits[name][want] == 0 {
				t.Errorf("%s: expected %s match, got %v", name, want, hits[name])
			}
		}
	}
}

func TestFSHashDigestSanitizersPython(t *testing.T) {
	files := map[string]string{
		"safe_hash.py": `import hashlib
import os
from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-safe")
BASE = Path("/srv/base")


@mcp.tool()
def read_hashed(data: str) -> str:
    digest = hashlib.sha256(data.encode()).hexdigest()
    return (BASE / digest).read_text(encoding="utf-8")


@mcp.tool()
def write_hashed(data: str) -> str:
    hasher = hashlib.sha256(data.encode())
    digest = hasher.hexdigest()
    (BASE / digest).write_text("ok", encoding="utf-8")
    return "ok"


@mcp.tool()
def delete_hashed(data: str) -> str:
    digest = hashlib.new("sha256", data.encode()).hexdigest()
    os.remove(BASE / digest)
    return "ok"
`,
		"neg_raw_digest.py": `import hashlib
from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-negative")
BASE = Path("/srv/base")


@mcp.tool()
def read_raw(data: str) -> str:
    digest = hashlib.sha256(data.encode()).digest().hex()
    return (BASE / digest).read_text(encoding="utf-8")


@mcp.tool()
def write_raw(data: str) -> str:
    digest = hashlib.sha256(data.encode()).digest().hex()
    (BASE / digest).write_text("ok", encoding="utf-8")
    return "ok"


@mcp.tool()
def delete_raw(data: str) -> str:
    digest = hashlib.sha256(data.encode()).digest().hex()
    (BASE / digest).unlink(missing_ok=True)
    return "ok"
`,
		"neg_tainted_suffix.py": `import hashlib
from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fs-negative")
BASE = Path("/srv/base")


@mcp.tool()
def write_suffix(name: str) -> str:
    digest = hashlib.sha256(name.encode()).hexdigest()
    (BASE / (name + "_" + digest)).write_text("ok", encoding="utf-8")
    return "ok"
`,
	}
	hits := make(map[string]map[string]int)
	for _, match := range scanSinkFixtures(t, files) {
		if !isFSPathRule(match.RuleID) {
			continue
		}
		if hits[match.Span.Path] == nil {
			hits[match.Span.Path] = make(map[string]int)
		}
		hits[match.Span.Path][match.RuleID]++
	}
	if len(hits["safe_hash.py"]) != 0 {
		t.Fatalf("safe_hash.py unexpected matches: %v", hits["safe_hash.py"])
	}
	for _, want := range []string{"fs-read", "fs-write-taint", "fs-delete-taint"} {
		if hits["neg_raw_digest.py"][want] == 0 {
			t.Errorf("neg_raw_digest.py expected %s, got %v", want, hits["neg_raw_digest.py"])
		}
	}
	if hits["neg_tainted_suffix.py"]["fs-write-taint"] == 0 {
		t.Errorf("neg_tainted_suffix.py expected fs-write-taint, got %v", hits["neg_tainted_suffix.py"])
	}
}
