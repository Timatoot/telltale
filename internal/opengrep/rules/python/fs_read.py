import hashlib
import io
import os
import re
from pathlib import Path

from fixtures import FIXED_REPORTS, REPORTS_DIR


@mcp.tool()
def sample(path: str):
    # ruleid: fs-read
    with open(path) as source:
        return source.read()


@mcp.tool()
def local_notes(encoding):
    # ok: fs-read
    return open("notes.txt", encoding=encoding)


@mcp.tool()
def write_only(path):
    # ok: fs-read
    return open(path, "w")


@mcp.tool()
async def reads(path):
    p = Path(path)
    # ruleid: fs-read
    io.open(path, mode="rb")
    # ruleid: fs-read
    os.open(path, os.O_RDONLY)
    # ok: fs-read
    os.open(path, os.O_WRONLY)
    # ruleid: fs-read
    p.read_text()
    # ruleid: fs-read
    p.read_bytes()
    # ruleid: fs-read
    Path(path).open()
    # ruleid: fs-read
    p.open(encoding="utf-8")
    # ok: fs-read
    p.open(mode="wb")


@mcp.tool()
def confined(name):
    root = Path("/fixture/catalog").resolve()
    candidate = (root / name).resolve()
    if candidate.is_relative_to(root):
        # ok: fs-read
        return candidate.read_text()


@mcp.tool()
def shared_prefix(name):
    # /fixture/catalog-backup is a sibling of /fixture/catalog.
    root = Path("/fixture/catalog").resolve()
    candidate = (root / name).resolve()
    if str(candidate).startswith(str(root)):
        # ruleid: fs-read
        return candidate.read_text()


def local_helper(path):
    # Registration may be in another module; handler attribution happens later.
    # ruleid: fs-read
    return open(path)


def local_notes_by_encoding(encoding):
    # ok: fs-read
    return open("notes.txt", encoding=encoding)


def factory():
    def nested(path):
        # ruleid: fs-read
        return open(path)
    return nested


class Reader:
    def read(self, path):
        # ruleid: fs-read
        return open(path)

    def read_self_attr(self):
        # ok: fs-read
        return open(self.default_path)


def registered(path):
    # ruleid: fs-read
    return open(path)


mcp.add_tool(registered)


@mcp.tool()
def branch_scope(name):
    root = Path("/fixture/catalog").resolve()
    candidate = (root / name).resolve()
    if candidate.is_relative_to(root):
        # ok: fs-read
        return candidate.read_bytes()
    # ruleid: fs-read
    return candidate.read_bytes()


@mcp.tool()
def wrong_root(name, other):
    root = Path(other).resolve()
    candidate = (root / name).resolve()
    if candidate.is_relative_to(root):
        # ruleid: fs-read
        return candidate.read_text()


@mcp.tool()
def alternate_branch(name):
    root = Path("/fixture/catalog").resolve()
    candidate = (root / name).resolve()
    if candidate.is_relative_to(root):
        # ok: fs-read
        return candidate.read_text()
    else:
        # ruleid: fs-read
        return candidate.read_text()


@mcp.tool()
def keyword_modes(name):
    # ruleid: fs-read
    io.open(file=name, mode="rb")
    # ruleid: fs-read
    os.open(path=name, flags=os.O_RDONLY)
    # ok: fs-read
    os.open(path=name, flags=os.O_WRONLY | os.O_CREAT)


@mcp.tool()
def default_mode(name):
    # ruleid: fs-read
    return open(name, encoding="utf-8")


# Synthetic sibling input for both versions of the containment check.
sibling = "/fixture/catalog-backup/notes.txt"
confined(sibling)
shared_prefix(sibling)


@mcp.tool()
def check_one_read_another(name, other):
    root = Path("/fixture/catalog").resolve()
    candidate = (root / name).resolve()
    if candidate.is_relative_to(root):
        # ruleid: fs-read
        return Path(other).read_text()


def kw_registered(path):
    # ruleid: fs-read
    return open(path)


mcp.add_tool(fn=kw_registered)

MODULE_ROOT = Path("/fixture/catalog").resolve()


@mcp.tool()
def confined_inverted_raise(name):
    candidate = (MODULE_ROOT / name).resolve()
    if not candidate.is_relative_to(MODULE_ROOT):
        raise ValueError("outside")
    # ok: fs-read
    return candidate.read_text(encoding="utf-8")


@mcp.tool()
def confined_with_open(name):
    root = Path("/fixture/catalog").resolve()
    candidate = (root / name).resolve()
    if candidate.is_relative_to(root):
        # ok: fs-read
        with open(candidate, "r", encoding="utf-8") as f:
            return f.read()


@mcp.tool()
def unguarded_inverted_log(name):
    root = Path("/fixture/catalog").resolve()
    candidate = (root / name).resolve()
    if not candidate.is_relative_to(root):
        print("warning")
    # ruleid: fs-read
    return candidate.read_text()


@mcp.tool()
def inverted_wrong_root(name, other):
    root = Path(other).resolve()
    candidate = (root / name).resolve()
    if not candidate.is_relative_to(root):
        raise ValueError("outside")
    # ruleid: fs-read
    return candidate.read_text()


@mcp.tool()
def slash_root_bypass(name):
    root = Path("/").resolve()
    candidate = (root / name).resolve()
    if not candidate.is_relative_to(root):
        raise ValueError("outside")
    # ruleid: fs-read
    return candidate.read_text()


@mcp.tool()
def parent_traversal_root_bypass(name):
    root = Path("/fixture/..").resolve()
    candidate = (root / name).resolve()
    if candidate.is_relative_to(root):
        # ruleid: fs-read
        return candidate.read_text()



def constant_lookup(key):
    query = "SELECT value FROM records WHERE id = ?"
    row = db.execute(query, (key,)).fetchone()
    # ok: fs-read
    open(row["value"])
    # ruleid: fs-read
    open(key)


def multi_arg_lookup(tenant, key):
    row = db.fetchrow("SELECT value FROM records WHERE tenant = $1 AND id = $2", tenant, key)
    # ok: fs-read
    open(row["value"])
    # ruleid: fs-read
    open(key)


def nested_containment(name):
    path = (REPORTS_DIR / name).resolve()
    if not path.is_relative_to(REPORTS_DIR.resolve()):
        raise ValueError("outside")
    note("checked")
    try:
        with transaction():
            if ready():
                # ok: fs-read
                open(path)
    except OSError:
        pass


def nested_commonpath(name):
    path = os.path.realpath(os.path.join(FIXED_REPORTS, name))
    if os.path.commonpath([FIXED_REPORTS, path]) != FIXED_REPORTS:
        return
    note("checked")
    with transaction():
        # ok: fs-read
        open(path)


def untrusted_containment(name, root):
    path = Path(name).resolve()
    if not path.is_relative_to(root.resolve()):
        raise ValueError("outside")
    # ruleid: fs-read
    open(path)


def unchecked_containment(name, other, replace):
    path = (REPORTS_DIR / name).resolve()
    if not path.is_relative_to(REPORTS_DIR.resolve()):
        return
    if replace:
        path = Path(other)
    # ruleid: fs-read
    open(path)


def root_and_unresolved_paths(name):
    path = Path(name).resolve()
    if not path.is_relative_to(Path("/")):
        return
    # ruleid: fs-read
    open(path)

    path = Path(name)
    if not path.is_relative_to(REPORTS_DIR.resolve()):
        return
    # ruleid: fs-read
    open(path)


def strict_filenames(name):
    # ok: fs-read
    open(re.sub(r"[^A-Za-z0-9.-]+", "-", name).strip("-."))
    # ok: fs-read
    open(re.compile(r"[^A-Za-z0-9_]+").sub("_", name))
    # ruleid: fs-read
    open(re.sub(r"[^A-Za-z0-9.-]+", "-", name))
    # ruleid: fs-read
    open(re.sub(r"[^A-Za-z0-9/-]+", "-", name))
    # ruleid: fs-read
    open(re.sub(r"[^A-Za-z0-9-]+", "/", name))
    # ruleid: fs-read
    open(re.sub(r"[^A-Za-z0-9-]+", "-", name, count=1))
    # ruleid: fs-read
    open(re.sub(r"\.\.", "-", name))
    # ruleid: fs-read
    open(re.sub(r"[^\\w-]+", "-", name))
    # ok: fs-read
    open(re.compile(r"[^A-Za-z0-9._-]+").sub("-", name).lstrip(".").rstrip(".-"))


def local_non_literal_root(name):
    root = Path(__file__).resolve().parent / "reports"
    path = (root / name).resolve()
    note("resolved")
    if not path.is_relative_to(root.resolve()):
        return
    # ok: fs-read
    open(path)


def resolved_commonpath_root(name):
    path = (REPORTS_DIR / name).resolve()
    if os.path.commonpath([path, REPORTS_DIR.resolve()]) != str(REPORTS_DIR.resolve()):
        return
    # ok: fs-read
    open(path)


def rejected_else(name):
    path = (REPORTS_DIR / name).resolve()
    if not path.is_relative_to(REPORTS_DIR.resolve()):
        return
    else:
        # ruleid: fs-read
        open(path)


def partly_resolved(name, other):
    path = Path(name).resolve() / other
    if not path.is_relative_to(REPORTS_DIR.resolve()):
        return
    # ruleid: fs-read
    open(path)


def tuple_rebound(name, other):
    path = (REPORTS_DIR / name).resolve()
    if not path.is_relative_to(REPORTS_DIR.resolve()):
        return
    path, unused = Path(other), None
    # ruleid: fs-read
    open(path)


def imported_root_shadowed(name, other, override):
    if override:
        REPORTS_DIR = Path(other).resolve()
    path = Path(name).resolve()
    if not path.is_relative_to(REPORTS_DIR.resolve()):
        return
    # ruleid: fs-read
    open(path)


def local_root_rebound(name, other, replace):
    root = Path("/fixture/reports").resolve()
    if replace:
        root = Path(other).resolve()
    path = Path(name).resolve()
    if not path.is_relative_to(root):
        return
    # ruleid: fs-read
    open(path)


HOME_REPORTS = Path.home() / ".librecrawl" / "reports"
ENV_REPORTS = Path(os.environ.get("REPORTS_DIR", "/var/lib/reports"))
DERIVED_REPORTS = HOME_REPORTS / "nested"
PARENT_REPORTS = Path(__file__).parent.parent / "reports"
BAD_ENV_ROOT = Path(os.environ.get("REPORTS_DIR", "/"))
BAD_DOTDOT_ROOT = Path.home() / ".."
BAD_SLASH_ROOT = Path("/")
UNTRUSTED_VAR = os.environ.get("REPORTS_DIR", "/var/lib/reports")
BAD_VAR_ROOT = Path(UNTRUSTED_VAR).resolve()
FILE_PARENT_ROOT = Path(__file__).resolve().parent


def param_reuse_and_kwargs(path):
    path = (REPORTS_DIR / path).resolve()
    if not path.is_relative_to(REPORTS_DIR.resolve()):
        log("blocked")
        return "denied"
    helper(path=path, msg=f"path={path}")
    # ok: fs-read
    return open(path)


def two_step_resolve(name):
    p = REPORTS_DIR / name
    p = p.resolve()
    if not p.is_relative_to(REPORTS_DIR.resolve()):
        return
    # ok: fs-read
    return open(p)


def module_non_literal_roots(name):
    p1 = (HOME_REPORTS / name).resolve()
    if not p1.is_relative_to(HOME_REPORTS.resolve()):
        return
    # ok: fs-read
    open(p1)

    p2 = (ENV_REPORTS / name).resolve()
    if not p2.is_relative_to(ENV_REPORTS.resolve()):
        return
    # ok: fs-read
    open(p2)

    p3 = (DERIVED_REPORTS / name).resolve()
    if not p3.is_relative_to(DERIVED_REPORTS.resolve()):
        return
    # ok: fs-read
    open(p3)

    p4 = (PARENT_REPORTS / name).resolve()
    if not p4.is_relative_to(PARENT_REPORTS.resolve()):
        return
    # ok: fs-read
    open(p4)


def rebound_inside_with_inverted(name, other):
    path = (REPORTS_DIR / name).resolve()
    if not path.is_relative_to(REPORTS_DIR.resolve()):
        log("blocked")
        return
    # ok: fs-read
    with open(path) as stream:
        path = Path(other)
        # ruleid: fs-read
        open(path)


def conditional_exit_inside_guard(name, strict):
    path = (REPORTS_DIR / name).resolve()
    if not path.is_relative_to(REPORTS_DIR.resolve()):
        if strict:
            return
    # ruleid: fs-read
    open(path)


def unsafe_module_roots(name):
    p1 = (BAD_ENV_ROOT / name).resolve()
    if not p1.is_relative_to(BAD_ENV_ROOT.resolve()):
        return
    # ruleid: fs-read
    open(p1)

    p2 = (BAD_DOTDOT_ROOT / name).resolve()
    if not p2.is_relative_to(BAD_DOTDOT_ROOT.resolve()):
        return
    # ruleid: fs-read
    open(p2)

    p3 = (BAD_SLASH_ROOT / name).resolve()
    if not p3.is_relative_to(BAD_SLASH_ROOT.resolve()):
        return
    # ruleid: fs-read
    open(p3)


def param_unresolved(path):
    if not path.is_relative_to(REPORTS_DIR.resolve()):
        return
    # ruleid: fs-read
    open(path)


def param_conditional_resolve(path, flag):
    if flag:
        path = Path(path).resolve()
    if not path.is_relative_to(REPORTS_DIR.resolve()):
        return
    # ruleid: fs-read
    open(path)


def rebound_between_resolve_and_guard(name, other):
    path = (REPORTS_DIR / name).resolve()
    path = Path(other)
    if not path.is_relative_to(REPORTS_DIR.resolve()):
        return
    # ruleid: fs-read
    open(path)


def rebound_via_walrus_and_as(name, other):
    p1 = (REPORTS_DIR / name).resolve()
    if not p1.is_relative_to(REPORTS_DIR.resolve()):
        return
    if (p1 := Path(other)):
        # ruleid: fs-read
        open(p1)

    p2 = (REPORTS_DIR / name).resolve()
    if not p2.is_relative_to(REPORTS_DIR.resolve()):
        return
    with pick(other) as p2:
        # ruleid: fs-read
        open(p2)


def nested_outer_param_root(other):
    root = Path(other)

    def inner(name):
        path = (root / name).resolve()
        if not path.is_relative_to(root.resolve()):
            return
        # ruleid: fs-read
        open(path)
    return inner


def hash_digest_read(data):
    digest = hashlib.sha256(data.encode()).hexdigest()
    # ok: fs-read
    return open(digest, encoding="utf-8").read()


def hash_variable_read(data):
    hasher = hashlib.sha256(data.encode())
    digest = hasher.hexdigest()
    # ok: fs-read
    return open(digest, encoding="utf-8").read()


def raw_digest_read(data):
    digest = hashlib.sha256(data.encode()).digest()
    # ruleid: fs-read
    return open(digest, encoding="utf-8").read()
def safe_confined_variants(repo_name, subpath, base):
    root = Path("/fixture/repos").resolve()
    resolved = (root / repo_name).resolve().relative_to(root)
    git_dir = git.Repo(resolved).git_dir
    # ok: fs-read
    (git_dir / "MERGE_HEAD").read_text()
    # ok: fs-read
    (resolved / "MERGE_HEAD").read_text()
    # ruleid: fs-read
    (resolved / subpath).read_text()
    bad_root = Path(base).resolve()
    bad = (bad_root / repo_name).resolve().relative_to(bad_root)
    # ruleid: fs-read
    bad.read_text()


def safe_confined_two_step(repo_name):
    root = Path("/fixture/repos").resolve()
    resolved = (root / repo_name).resolve()
    confined = resolved.relative_to(root)
    # ok: fs-read
    return (confined / "MERGE_HEAD").read_text()


def safe_confined_direct_return(repo_name):
    root = Path("/fixture/repos").resolve()
    # ok: fs-read
    return ((root / repo_name).resolve().relative_to(root) / "MERGE_HEAD").read_text()


def resolve_strict_reassigned(user_path, other):
    root = Path("/fixture/repos").resolve()
    resolved = (root / user_path).resolve(strict=False)
    resolved = root / user_path
    target = resolved.relative_to(root)
    # ruleid: fs-read
    target.read_text()

    p2 = (root / user_path).resolve(strict=True)
    p2 = Path(other)
    if not p2.is_relative_to(root):
        return
    # ruleid: fs-read
    open(p2)


def local_root_reassigned_variants(name, other):
    r1 = Path("/fixture/repos").resolve()
    _, r1 = None, Path(other).resolve()
    p1 = (r1 / name).resolve()
    if p1.is_relative_to(r1):
        # ruleid: fs-read
        open(p1)

    r2 = Path("/fixture/repos").resolve()
    if (r2 := Path(other).resolve()):
        p2 = (r2 / name).resolve()
        if p2.is_relative_to(r2):
            # ruleid: fs-read
            open(p2)

    r3 = Path("/fixture/repos").resolve()
    for r3 in [Path(other).resolve()]:
        p3 = (r3 / name).resolve()
        if p3.is_relative_to(r3):
            # ruleid: fs-read
            open(p3)

    r4 = Path("/fixture/repos").resolve()
    with pick(other) as r4:
        p4 = (r4 / name).resolve()
        if p4.is_relative_to(r4):
            # ruleid: fs-read
            open(p4)


def local_for_iteration_safe(name):
    root = Path("/fixture/repos").resolve()
    p = (root / name).resolve()
    if not p.is_relative_to(root):
        return
    for item in (p, root):
        log(item)
    # ok: fs-read
    open(p)


def var_and_file_module_roots(name):
    p_bad = (BAD_VAR_ROOT / name).resolve()
    if not p_bad.is_relative_to(BAD_VAR_ROOT):
        return
    # ruleid: fs-read
    open(p_bad)

    p_ok = (FILE_PARENT_ROOT / name).resolve()
    if not p_ok.is_relative_to(FILE_PARENT_ROOT):
        return
    # ok: fs-read
    open(p_ok)
