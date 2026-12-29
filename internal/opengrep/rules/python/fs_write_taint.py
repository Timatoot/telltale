import aiofiles
import hashlib
import io
import os
import re
import shutil
import tarfile
import zipfile
from pathlib import Path

from fixtures import FIXED_REPORTS, REPORTS_DIR


def write(name, data):
    # ruleid: fs-write-taint
    open(name, "w")
    # ruleid: fs-write-taint
    io.open(file=name, mode="r+b")
    # ruleid: fs-write-taint
    aiofiles.open(name, mode="x")
    path = Path(name)
    # ruleid: fs-write-taint
    path.write_text("fixture")
    # ruleid: fs-write-taint
    Path(name).write_bytes(b"fixture")
    # ruleid: fs-write-taint
    path.open("ab")
    # ruleid: fs-write-taint
    shutil.copy2("fixture", name)
    # ruleid: fs-write-taint
    shutil.move("fixture", dst=name)
    # ok: fs-write-taint
    shutil.copyfile(name, "fixed")
    # ok: fs-write-taint
    open(name, mode="rb")
    # ok: fs-write-taint
    Path("fixed").write_bytes(data)


class Archives:
    def unpack(self, target, archive: zipfile.ZipFile):
        with tarfile.open("fixture.tar") as tar:
            # ruleid: fs-write-taint
            tar.extractall(path=target)
        # ruleid: fs-write-taint
        archive.extract("member", target)
        # ok: fs-write-taint
        archive.extract("member", "fixed")


def contained(name, other):
    root = Path("/fixture").resolve()
    path = (root / name).resolve()
    if path.is_relative_to(root):
        # ok: fs-write-taint
        path.write_text("fixture")
        # ruleid: fs-write-taint
        open(other, "wb")
    # ruleid: fs-write-taint
    path.write_text("fixture")


def common(name):
    root = Path("/fixture").resolve()
    path = (root / name).resolve()
    if os.path.commonpath([path, root]) != str(root):
        raise ValueError()
    # ok: fs-write-taint
    open(path, "w")


def prefix(name):
    root = Path("/fixture").resolve()
    path = (root / name).resolve()
    if str(path).startswith(str(root)):
        # ruleid: fs-write-taint
        path.write_bytes(b"fixture")


def mixed_condition(name, override):
    root = Path("/fixture").resolve()
    path = (root / name).resolve()
    if path.is_relative_to(root) or override:
        # ruleid: fs-write-taint
        open(path, "w")


def unchecked_operand(name):
    root = Path("/fixture").resolve()
    path = (root / name).resolve()
    if path.is_relative_to(root):
        # ruleid: fs-write-taint
        open(name, "wb")


def descriptors(name):
    # ruleid: fs-write-taint
    os.open(name, os.O_CREAT | os.O_WRONLY)
    # ok: fs-write-taint
    os.open(name, os.O_RDONLY)
    # ruleid: fs-write-taint
    os.replace("fixture", name)
    # ruleid: fs-write-taint
    os.rename(name, "fixed")
    # ruleid: fs-write-taint
    shutil.move(name, "fixed")


def archive_context(target):
    with zipfile.ZipFile("fixture.zip") as archive:
        # ruleid: fs-write-taint
        archive.extractall(target)
        # ok: fs-write-taint
        archive.extractall("fixed", members=[target])


def confined_with(name):
    root = Path("/fixture").resolve()
    path = (root / name).resolve()
    if path.is_relative_to(root):
        # ok: fs-write-taint
        with open(path, "w") as stream:
            stream.write("fixture")


WORKSPACE = Path("/workspace")


def joined_without_resolve(name):
    target = WORKSPACE / name
    # ruleid: fs-write-taint
    target.write_text("fixture")
    # ruleid: fs-write-taint
    (WORKSPACE / name).open("w")


def realpath_commonpath(name):
    root = os.path.realpath("/fixture")
    path = os.path.realpath(os.path.join(root, name))
    if os.path.commonpath([root, path]) != root:
        raise ValueError()
    # ok: fs-write-taint
    open(path, "w")


def reversed_commonpath_and_relative_root(name):
    root = Path("workspace").resolve()
    path = (root / name).resolve()
    if os.path.commonpath([root, path]) != str(root):
        raise ValueError()
    # ok: fs-write-taint
    open(path, "w")


def rebound_inside_with(name, other):
    root = Path("/fixture").resolve()
    path = (root / name).resolve()
    if path.is_relative_to(root):
        # ok: fs-write-taint
        with open(path, "w") as stream:
            path = Path(other)
            # ruleid: fs-write-taint
            open(path, "w")



def constant_lookup(key):
    query = "SELECT value FROM records WHERE id = ?"
    row = db.execute(query, (key,)).fetchone()
    # ok: fs-write-taint
    open(row["value"], "w")
    # ruleid: fs-write-taint
    open(key, "w")


def nested_containment(name):
    path = (REPORTS_DIR / name).resolve()
    if not path.is_relative_to(REPORTS_DIR.resolve()):
        raise ValueError("outside")
    note("checked")
    try:
        with transaction():
            if ready():
                # ok: fs-write-taint
                open(path, "w")
    except OSError:
        pass


def nested_commonpath(name):
    path = os.path.realpath(os.path.join(FIXED_REPORTS, name))
    if os.path.commonpath([FIXED_REPORTS, path]) != FIXED_REPORTS:
        return
    note("checked")
    with transaction():
        # ok: fs-write-taint
        open(path, "w")


def untrusted_containment(name, root):
    path = Path(name).resolve()
    if not path.is_relative_to(root.resolve()):
        raise ValueError("outside")
    # ruleid: fs-write-taint
    open(path, "w")


def unchecked_containment(name, other, replace):
    path = (REPORTS_DIR / name).resolve()
    if not path.is_relative_to(REPORTS_DIR.resolve()):
        return
    if replace:
        path = Path(other)
    # ruleid: fs-write-taint
    open(path, "w")


def root_and_unresolved_paths(name):
    path = Path(name).resolve()
    if not path.is_relative_to(Path("/")):
        return
    # ruleid: fs-write-taint
    open(path, "w")

    path = Path(name)
    if not path.is_relative_to(REPORTS_DIR.resolve()):
        return
    # ruleid: fs-write-taint
    open(path, "w")


def strict_filenames(name):
    # ok: fs-write-taint
    open(re.sub(r"[^A-Za-z0-9.-]+", "-", name).strip("-."), "w")
    # ok: fs-write-taint
    open(re.compile(r"[^A-Za-z0-9_]+").sub("_", name), "w")
    # ruleid: fs-write-taint
    open(re.sub(r"[^A-Za-z0-9.-]+", "-", name), "w")
    # ruleid: fs-write-taint
    open(re.sub(r"[^A-Za-z0-9/-]+", "-", name), "w")
    # ruleid: fs-write-taint
    open(re.sub(r"[^A-Za-z0-9-]+", "/", name), "w")
    # ruleid: fs-write-taint
    open(re.sub(r"[^A-Za-z0-9-]+", "-", name, count=1), "w")


HOME_REPORTS = Path.home() / ".librecrawl" / "reports"
BAD_ENV_ROOT = Path(os.environ.get("REPORTS_DIR", "/"))


def param_reuse_and_module_root(path):
    path = (HOME_REPORTS / path).resolve()
    if not path.is_relative_to(HOME_REPORTS.resolve()):
        log("blocked")
        return "denied"
    helper(path=path)
    # ok: fs-write-taint
    open(path, "w")


def two_step_resolve_write(name):
    p = REPORTS_DIR / name
    p = p.resolve()
    if not p.is_relative_to(REPORTS_DIR.resolve()):
        return
    # ok: fs-write-taint
    p.write_text("fixture")


def conditional_exit_and_unsafe_root(name, strict):
    path = (REPORTS_DIR / name).resolve()
    if not path.is_relative_to(REPORTS_DIR.resolve()):
        if strict:
            return
    # ruleid: fs-write-taint
    open(path, "w")

    bad = (BAD_ENV_ROOT / name).resolve()
    if not bad.is_relative_to(BAD_ENV_ROOT.resolve()):
        return
    # ruleid: fs-write-taint
    open(bad, "w")


def hash_digest_write(data):
    digest = hashlib.sha256(data.encode()).hexdigest()
    # ok: fs-write-taint
    open(digest, "w")


def hash_variable_write(data):
    hasher = hashlib.sha256(data.encode())
    digest = hasher.hexdigest()
    # ok: fs-write-taint
    open(digest, "w")


def raw_digest_write(data):
    digest = hashlib.sha256(data.encode()).digest()
    # ruleid: fs-write-taint
    open(digest, "w")
def safe_confined_variants(repo_name, subpath, base):
    root = Path("/fixture/repos").resolve()
    resolved = (root / repo_name).resolve().relative_to(root)
    git_dir = git.Repo(resolved).git_dir
    # ok: fs-write-taint
    open(git_dir / "MERGE_HEAD", "w")
    # ok: fs-write-taint
    open(resolved / "MERGE_HEAD", "w")
    # ruleid: fs-write-taint
    open(resolved / subpath, "w")
    bad_root = Path(base).resolve()
    bad = (bad_root / repo_name).resolve().relative_to(bad_root)
    # ruleid: fs-write-taint
    open(bad, "w")


def safe_confined_two_step(repo_name):
    root = Path("/fixture/repos").resolve()
    resolved = (root / repo_name).resolve()
    confined = resolved.relative_to(root)
    # ok: fs-write-taint
    open(confined / "MERGE_HEAD", "w")


def safe_confined_direct_return(repo_name):
    root = Path("/fixture/repos").resolve()
    # ok: fs-write-taint
    open((root / repo_name).resolve().relative_to(root) / "MERGE_HEAD", "w")
