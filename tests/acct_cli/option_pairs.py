"""Pair remaining non-group options using isolated HOST CLI fixtures."""
import argparse
import csv
from hashlib import sha256
import io
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
REF = HERE.parent / "acct"
FILES = ("option_observations.tsv", "subid_disabled.tsv", "dir_fields.tsv", "adm_fields.tsv")
DIGEST = "ededdb25ab1f8fb1457d7214ede8939ffb6e7b7fb4e6f847be2a0d39dfa7ab3e"
FAMILIES = {
    "prefix": "chage.10 useradd.22 userdel.05 usermod.16",
    "managed": "useradd.12 useradd.15 usermod.11 userdel.03",
    "marker": "gpasswd.05 gpasswd.06 usermod.10 usermod.19",
    "subid": "useradd.08 usermod.20 usermod.21 usermod.22 usermod.23",
    "selinux": "useradd.26 useradd.27 userdel.06 usermod.24 usermod.25",
    "policy": "useradd.01 usermod.02 pwck.01 useradd.18 usermod.12 userdel.01",
    "skip-root": "chage.09 chpasswd.05 gpasswd.04 grpck.03 pwck.05 useradd.21 userdel.04 usermod.15",
    "skip-batch-prefix": "chpasswd.06",
    "skip-provider": "useradd.19 usermod.13 chpasswd.02 chpasswd.04",
}
TABLES = ("passwd", "shadow", "group", "gshadow")
HEADER = ("source case_id probe route exit preview_exit stdout preview_stdout stderr preview_stderr "
          "changes preview_tables preview_backups preview_state preview_home stderr_sha256").split()


def require(ok, what):
    if not ok:
        raise ValueError(what)


def records():
    digest = sha256(b"".join(sha256((REF / f).read_bytes()).digest() for f in FILES))
    require(digest.hexdigest() == DIGEST, "review upstream option fixtures")
    routes = {key: tag for tag, items in FAMILIES.items() for key in items.split()}
    require(len(routes) == sum(len(v.split()) for v in FAMILIES.values()) == 41, "bad options")
    for i, name in enumerate(FILES[:2]):
        with (REF / name).open(encoding="ascii") as stream:
            rows = [r for r in csv.DictReader(stream, delimiter="\t")
                    if r["case_id"].split(".")[0] not in {"groupadd", "groupmod", "groupdel"}]
        ids = {key for key in routes if not i or routes[key] == "subid"}
        requests = {(r["case_id"], r["probe"]) for r in rows}
        require(len(requests) == len(rows) and requests == {
            (k, side) for k in ids for side in ("primary", "alternate")}, name)
        for r in rows:
            yield ("subid-off" if i else "baseline"), routes[r["case_id"]], r


def snapshot(root):
    return {p.name: (p.stat().st_ino, p.stat().st_mode, p.stat().st_mtime_ns, p.read_bytes())
            for p in root.iterdir() if p.is_file()}


def tree(root):
    state = {}
    for p in root.rglob("*"):
        require(not p.is_symlink(), "unexpected link")
        st = p.stat()
        state[p.relative_to(root)] = (st.st_ino, st.st_mode, st.st_mtime_ns,
                                     p.read_bytes() if p.is_file() else None)
    return state


def field(root, file, name):
    rows = [s.split(":") for s in (root / file).read_text("ascii").splitlines()
            if s.startswith(name + ":")]
    require(len(rows) <= 1, file)
    return rows[0] if rows else []


def replay(bindir, work, family, row):
    key = row["case_id"]
    primary = row["probe"] == "primary"
    tool, *args = shlex.split(row["command"])
    require(tool == key.split(".")[0] and row["stdin"] == "empty", key)
    prefix = family == "prefix"
    inner = work / "image/etc"

    def run(root, command, *argv, setup=True):
        p = subprocess.run([bindir / command, "--workspace", root, *argv], cwd=work,
                           env=dict(os.environ, LC_ALL="C", TZ="UTC"),
                           input=b"", capture_output=True, timeout=15)
        require((not setup or p.returncode == 0) and 0 <= p.returncode < 124, (key, command))
        return p

    def init(root, name, uid, managed=False):
        run(root, "groupadd", "-g", str(uid), "base")
        run(root, "groupadd", "-g", str(uid + 2), "aux")
        run(root, "useradd", "-N", "-g", "base", "-u", str(uid), "-m" if managed else "-M", name)

    run(work, "acct-init")
    home = work / "home"
    if family == "managed":
        for path in (home, work / "etc", work / "etc/skel", home / "template"):
            path.mkdir(mode=0o700)
            if path.name in ("skel", "template"):
                (path / "note").write_text(path.name, encoding="ascii")
                (path / "note").chmod(0o600)
    init(work, "outer", 1000, key in {"usermod.11", "userdel.03"})
    if key == "gpasswd.06":
        run(work, "gpasswd", "-r", "aux")
    if prefix:
        supplied = "/work/view" if primary else "/work/absent"
        require(sum(supplied in a for a in args) == 1, key)
        args = [a.replace(supplied, "/image") for a in args]
        if primary:
            inner.parent.mkdir(mode=0o700)
            inner.mkdir(mode=0o700)
            run(inner, "acct-init")
            init(inner, "inner", 2000)
    root = inner if prefix and primary else work
    before = snapshot(root)
    outside = snapshot(work)
    nodes = tree(work)
    old_home = (home / "outer").stat().st_ino if (home / "outer").exists() else None
    receipt = primary and key in ("usermod.10", "usermod.19")

    def status():
        return run(root, "acct-fsck").stdout, run(root, "acct-events").stdout

    if receipt:
        previous = status()
    p = run(work, tool, *args, setup=False)
    after = snapshot(root)
    if prefix:
        require(snapshot(work) == outside and inner.exists() == primary, "outer mutation " + key)
    changed = [t for t in TABLES if before[t][-1] != after[t][-1]]
    saved = []
    for t in TABLES:
        backup = t + "-"
        if before.get(backup) != after.get(backup):
            require(after[backup][-1] == after[t][-1], "bad backup " + key)
            saved.append(t)
    require(saved == (list(TABLES) if changed else []), "missing backup " + key)
    state = before[".acct.state"] != after[".acct.state"]
    expected = {"chage.10": ["shadow"], "useradd.22": ["passwd", "shadow"],
                "userdel.05": ["passwd", "shadow"], "usermod.16": ["passwd"],
                "useradd.15": ["passwd", "shadow"], "usermod.11": ["passwd"],
                "userdel.03": ["passwd", "shadow"], "gpasswd.05": ["gshadow"],
                "gpasswd.06": ["gshadow"]}
    require(changed == (expected.get(key, []) if primary else []), "wrong table set " + key)
    require(state == (bool(changed) or receipt), "private receipt " + key)
    if receipt:
        require(status() == previous and field(work, "shadow", "outer")[1] == "!", key)
        nodes.pop(Path(".acct.state"))
        current = tree(work)
        current.pop(Path(".acct.state"))
        require(nodes == current, "receipt-only case " + key)
    view = "-"
    if p.returncode:
        require(not changed and not p.stdout and p.stderr, "bad refusal " + key)
        if not receipt:
            require(before == after and nodes == tree(work), "changed on refusal " + key)
    else:
        require(primary and family in ("managed", "prefix", "marker"), "unexpected success " + key)
        require(not p.stdout and not p.stderr, "output " + key)
        if key == "chage.10":
            require(field(root, "shadow", "inner")[3] == "3", key)
        elif key == "useradd.22":
            require(field(root, "passwd", "extra")[2:4] == ["2004", "2000"], key)
        elif key == "userdel.05":
            require(not any(field(root, t, "inner") for t in TABLES[:2]), key)
        elif key == "usermod.16":
            require(field(root, "passwd", "inner")[4] == "edited", key)
        elif key in ("useradd.12", "useradd.15"):
            require(field(root, "passwd", "extra")[5] == "/home/extra", key)
            view = (home / "extra/note").read_text("ascii")
            require(view == ("template" if key == "useradd.12" else "skel"), key)
        elif key == "usermod.11":
            require(not (home / "outer").exists() and (home / "moved/note").read_bytes() == b"skel"
                    and field(root, "passwd", "outer")[5] == "/home/moved", key)
            require((home / "moved").stat().st_ino == old_home, key)
            view = "moved"
        elif key == "userdel.03":
            retired = list(work.glob(".acct.retired.*"))
            require(not (home / "outer").exists() and len(retired) == 1 and
                    (retired[0] / "note").read_bytes() == b"skel" and
                    not any(field(root, t, "outer") for t in TABLES[:2]), key)
            require(retired[0].stat().st_ino == old_home, key)
            view = "retired"
        elif key in ("gpasswd.05", "gpasswd.06"):
            require(field(root, "gshadow", "aux")[1] == ("" if key == "gpasswd.05" else "!"), key)
        else:
            require(key == "usermod.10" and field(root, "shadow", "outer")[1] == "!", key)
    run(root, "acct-fsck")
    return (str(p.returncode), str(len(p.stdout)), str(len(p.stderr)), ",".join(changed) or "-",
            ",".join(saved) or "-", str(int(state)), view, sha256(p.stderr).hexdigest())


def report(bindir):
    for tool in ("chage", "groupadd", "acct-init", "acct-fsck", "acct-events", "pwck",
                 "gpasswd", "useradd", "userdel", "usermod"):
        path = bindir / tool
        require(path.is_file() and not path.is_symlink(), "preview required " + tool)
    yield HEADER
    results = {}
    for source, route, row in records():
        key = row["case_id"], row["probe"]
        effect = row["target" if route in ("prefix", "skip-root", "skip-batch-prefix") else "outer"]
        if route.startswith("skip-"):
            observed = ("n/a",) * 8
        elif source == "subid-off":
            command, observed = results[key]
            require(command == row["command"], "subid inputs")
        else:
            with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="options-") as d:
                observed = replay(bindir, Path(d).resolve(), route, row)
            results[key] = row["command"], observed
        code, stdout, stderr, *extra = observed
        yield [source, *key, route, row["exit"], code, row["stdout_bytes"], stdout,
               row["stderr_bytes"], stderr, effect, *extra]
    require(len(results) == 56, "preview inventory")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--tsv", action="store_true")
    args = parser.parse_args()
    output = io.StringIO()
    csv.writer(output, delimiter="\t", lineterminator="\n").writerows(report(args.bin.resolve()))
    if args.tsv:
        sys.stdout.write(output.getvalue())
    else:
        require(output.getvalue().encode("ascii") == (HERE / "option_pairs.tsv").read_bytes(),
                "option replay drift")
        print("92 historical rows, 56 distinct CLI calls, 10 additional build comparisons, 26 excluded")
