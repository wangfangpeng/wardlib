"""Check the isolated HOST libacct tree with real external C clients.

No install or workspace is opened. The trusted caller tests exercise valid
inputs separately. This consumer knows only the staged public header.
"""

import argparse
from collections import Counter
import csv
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
MAC = sys.platform == "darwin"
SHARED = "libacct.dylib" if MAC else "libacct.so"
STATIC = "libacct.a"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def run(args, work, env):
    proc = subprocess.run(args, cwd=work, env=env, text=True, capture_output=True, timeout=30)
    if proc.returncode:
        raise ValueError(f"{Path(args[0]).name} exited {proc.returncode}: {proc.stderr.strip()}")
    return proc.stdout.strip()


def signatures(header):
    # Independent types from the design, not inferred from the library.
    with (ROOT / "tests/acct/pre03.tsv").open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t", strict=True))
    expected = {r["name"]: r["signature"] for r in rows}
    require(len(expected) == len(rows) == 19, "PRE-03 inventory drift")
    expected["acct_workspace_status"] = "acct_rc(int,acct_summary*)"
    text = header.read_text(encoding="utf-8")
    names = re.findall(r"\b(acct_\w+)\s*\(", text)
    require(Counter(names) == Counter(expected.keys()), "review public declaration set")
    return expected


def inspect_tree(prefix, static, shared):
    build = prefix.parent
    cache = (build / "CMakeCache.txt").read_text(encoding="utf-8").splitlines()
    settings = {"WARD_BUILD_ROLE": "HOST", "WARD_ACCT_PREVIEW": "ON",
                "WARD_BUILD_PRODUCT": "OFF", "WARD_ENABLE_INSTALL": "OFF",
                "WARD_BUILD_STATIC": "ON" if static else "OFF",
                "WARD_BUILD_SHARED": "ON" if shared else "OFF"}
    for key, value in settings.items():
        require([line.partition("=")[2] for line in cache if line.startswith(key + ":")] == [value],
                "unexpected build setting " + key)
    for script in build.rglob("cmake_install.cmake"):
        require(not re.search(r"\bfile\s*\(\s*INSTALL\b", script.read_text(), re.I),
                "unexpected install action")
    # Check the complete exported tree even in detector builds, which skip
    # the recursive configuration checks. A stale disabled variant must fail.
    files = {Path("lib/pkgconfig/libacct.pc"), Path("include/ward/acct.h")}
    for name, enabled in ((STATIC, static), (SHARED, shared)):
        if enabled:
            files.add(Path("lib") / name)
    exported = [p for folder in ("include", "lib") for p in (prefix / folder).rglob("*")
                if not p.is_dir() or p.is_symlink()]
    require(all(not (prefix / folder).is_symlink() for folder in ("include", "lib")) and
            all(p.is_file() and not p.is_symlink() for p in exported) and
            {p.relative_to(prefix) for p in exported} == files, "unexpected public tree")
    header = prefix / "include/ward/acct.h"
    require(header.read_bytes() == (ROOT / "include/ward/acct.h").read_bytes(), "stale header")
    return signatures(header)


def symbols(library, shared, work, env):
    # Static archives also contain internal definitions needed for relocation.
    # Reject non-hidden ones. Shared libraries expose only the API allowlist.
    if MAC:
        output = run(["nm", "-gUm", library], work, env)
        return [line.split()[-1].removeprefix("_") for line in output.splitlines()
                if " external " in line and "private external " not in line]
    if shared:
        output = run(["nm", "-D", "-g", "--defined-only", "-P", library], work, env)
        return [line.split()[0].split("@")[0] for line in output.splitlines() if line.strip()]
    output = run(["readelf", "-W", "--syms", library], work, env)
    return [s[7] for s in map(str.split, output.splitlines())
            if len(s) >= 8 and s[4] in ("GLOBAL", "WEAK") and s[5] in ("DEFAULT", "PROTECTED")
            and s[6] != "UND"]


def package(prefix, work, env):
    tool = shutil.which("pkg-config") or shutil.which("pkgconf")
    require(tool, "pkg-config or pkgconf required")
    db = prefix / "lib/pkgconfig"
    env["PKG_CONFIG_LIBDIR"] = str(db)

    def query(*args):
        return run([tool, *args, "libacct"], work, env)

    pc = (db / "libacct.pc").read_text(encoding="utf-8")
    require(re.findall(r"^Name:\s*(.*)$", pc, re.M) == ["libacct"], "incorrect package name")
    require(query("--modversion") == "0.1.0", "incorrect preview version")
    require(not query("--print-requires") and not query("--print-requires-private"),
            "unavailable dependency in standalone preview")
    # A relocatable package derives prefix from pcfiledir and can retain '..'.
    for key, path in (("prefix", prefix), ("libdir", prefix / "lib"),
                      ("includedir", prefix / "include"), ("pcfiledir", db)):
        words = shlex.split(query("--variable=" + key))
        require(len(words) == 1 and Path(words[0]).resolve() == path,
                "unexpected package " + key)
    flags = shlex.split(query("--cflags"))
    libs = shlex.split(query("--libs"))
    private = shlex.split(query("--static", "--libs"))
    require(len(flags) == 1 and flags[0].startswith("-I") and
            Path(flags[0][2:]).resolve() == prefix / "include", "incorrect public include flags")
    require(len(libs) == 2 and libs[0].startswith("-L") and libs[1] == "-lacct" and
            Path(libs[0][2:]).resolve() == prefix / "lib", "incorrect public link flags")
    require(private == libs + ["-pthread"], "incorrect static dependency flags")
    return flags, libs, private


CLIENT = r"""
typedef char id_width[sizeof(acct_id) == 16 ? 1 : -1];
typedef char zero_status[ACCT_OK == 0 && ACCT_UNDECIDED == 0 && ACCT_PHASE_NONE == 0 ? 1 : -1];
#define CHECK(expr) do { if (!(expr)) return __LINE__; } while (0)
#define INVALID(call, out, empty) do { \
    memset(&(out), 0x51, sizeof(out)); \
    CHECK((call) == ACCT_INVALID); \
    CHECK(empty); \
} while (0)

static int blank(acct_id id)
{
    const acct_id zero = {{0}};
    return !memcmp(id.bytes, zero.bytes, sizeof(id.bytes));
}

int main(void)
{
    acct_domain *d = NULL;
    acct_view *v = NULL;
    acct_plan *p = NULL;
    acct_id id;
    acct_result r;
    acct_summary s;
    acct_issues i;
    acct_event e;
    acct_inventory m;
    acct_verdict verdict = ACCT_MATCH;
    acct_secret_span input = {NULL, 0};
    CHECK(client_acct_open(NULL, &d) == ACCT_INVALID && !d);
    CHECK(client_acct_snapshot(NULL, NULL, NULL, &v) == ACCT_INVALID && !v);
    CHECK(client_acct_check_secret(NULL, input, &verdict) == ACCT_INVALID &&
          verdict == ACCT_UNDECIDED);
    CHECK(client_acct_prepare(NULL, NULL, NULL, NULL, &p) == ACCT_INVALID && !p);
    INVALID(client_acct_status(NULL, &s), s, !s.epoch && !s.accounts && !s.group_rows);
    INVALID(client_acct_workspace_status(-1, &s), s, !s.epoch && !s.accounts && !s.group_rows);
    INVALID(client_acct_preflight(NULL, NULL, NULL, &m), m,
            !m.empty && !m.prohibited && !m.marked && !m.recognized &&
            !m.unsupported && !m.damaged && !m.blocked && !m.epoch &&
            !m.history_rows && !m.history_entries && !m.history_unsupported && !m.history_unknown);
#define NO_ISSUES (!i.count && !i.line && !i.field && !i.table && !i.code && !i.truncated)
    INVALID(client_acct_verify(NULL, &i), i, NO_ISSUES);
    INVALID(client_acct_verify_storage(NULL, NULL, &i), i, NO_ISSUES);
    INVALID(client_acct_issue_op(NULL, NULL, NULL, &id), id, blank(id));
#define UNKNOWN (r.phase == ACCT_PHASE_NONE && !r.epoch && blank(r.id))
    INVALID(client_acct_cancel_op(NULL, NULL, &id, &r), r, UNKNOWN);
    INVALID(client_acct_lookup(NULL, NULL, &id, &r), r, UNKNOWN);
    INVALID(client_acct_apply(NULL, NULL, &p, &r), r, UNKNOWN && !p);
    INVALID(client_acct_recover(NULL, NULL, &r), r, UNKNOWN);
    INVALID(client_acct_merge_failure(NULL, NULL, NULL, &r), r, UNKNOWN);
    INVALID(client_acct_notify_next(NULL, NULL, &e), e,
            blank(e.id.id) && !e.id.epoch && !e.id.recipient && !e.changes && !e.changed_tables);
    CHECK(client_acct_notify_ack(NULL, NULL, &e.id) == ACCT_INVALID);
    client_acct_plan_drop(&p);
    client_acct_view_drop(&v);
    client_acct_close(&d);
    client_acct_plan_drop(NULL);
    client_acct_view_drop(NULL);
    client_acct_close(NULL);
    CHECK(!d && !v && !p);
    return 0;
}
"""


def consumer(api):
    declarations = []
    for name, signature in api.items():
        result, params = signature.split("(", 1)
        declarations.append(f"static {result} (*volatile client_{name})({params} = {name};")
    return ("#include <ward/acct.h>\n#include <ward/acct.h>\n#include <string.h>\n"
            + "\n".join(declarations) + "\n" + CLIENT)


def check(args, prefix, work):
    api = inspect_tree(prefix, args.static, args.shared)
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("PKG_CONFIG") and k not in (
               "CPATH", "C_INCLUDE_PATH", "LIBRARY_PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH")}
    env.update(LC_ALL="C", TMPDIR=str(work), LLVM_PROFILE_FILE=str(work / "%m-%p.profraw"))
    flags, libs, private = package(prefix, work, env)
    source = work / "consumer.c"
    source.write_text(consumer(api), encoding="utf-8")
    for name, enabled in ((STATIC, args.static), (SHARED, args.shared)):
        if not enabled:
            continue
        library = prefix / "lib" / name
        actual = Counter(symbols(library, name == SHARED, work, env))
        expected = Counter(api.keys())
        require(actual == expected,
                f"{name}: missing {list(expected-actual)}, unexpected {list(actual-expected)}")
        # pkg-config --static supplies the dependency closure. Explicitly
        # bind the archive so the linker cannot prefer the shared variant.
        link = ([library, *private[len(libs):]] if name == STATIC
                else [*libs, "-Wl,-rpath," + str(library.parent)])
        for std in ("c99", "c11"):
            exe = work / ("client-" + std)
            run([args.cc, "-std=" + std, "-Wall", "-Wextra", "-Werror", *args.flag,
                 *flags, source, *link, "-o", exe], work, env)
            run([exe], work, env)
        print(f"{name}: C99 and C11 clients passed, {len(api)} public symbols")


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--prefix", type=Path)
    p.add_argument("--cc")
    p.add_argument("--render", choices=("consumer", "symbols"),
                   help="emit an input for the offline Linux guest to stdout")
    p.add_argument("--flag", action="append", default=[])
    p.add_argument("--static", action="store_true")
    p.add_argument("--shared", action="store_true")
    args = p.parse_args()
    if args.render:
        if args.prefix or args.cc or args.flag or args.static or args.shared:
            p.error("--render takes no build arguments")
        api = signatures(ROOT / "include/ward/acct.h")
        print(consumer(api) if args.render == "consumer" else "\n".join(sorted(api)))
        return
    if not args.cc or not args.prefix or not (args.static or args.shared):
        p.error("--cc, --prefix and at least one library kind required")
    prefix = args.prefix.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="abi-", dir=prefix.parent) as folder:
        check(args, prefix, Path(folder))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        sys.exit(str(exc))
