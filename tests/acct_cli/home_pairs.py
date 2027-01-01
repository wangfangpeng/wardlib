"""Compare the historical home fixtures with a private, non-installed preview."""
import argparse
import csv
from hashlib import sha256
import io
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

from group_pairs import FILES_MASK, SOURCE, inspect, mask, prepare, require, rows, run, select, stream

TABLE = Path(__file__).with_suffix(".tsv")
SERIES = ("home_observations", "home_parents", "home_overrides", "home_lifecycle")
PIN = "1abd21c02d012ecb89ada700c3938b258d8a88b1fc9f381889934ba006a31c8a"
# Additional isolated captures in acct-home-streams.md. All other non-empty
# streams lacking a digest remain unknown even if the lengths agree.
SUPPLEMENT = {
    "mv09": ("stderr", "7b594ed2d2186b2eebf45c818449a9dc8a03db0c980b98b17213e0354eaf6f3f"),
    "mv10": ("stdout", "a97247823158a7145ef1e25a3d3d5dc11f85023b176420f1f4f1e3a1a1851c05"),
    "rm05": ("stderr", "8f941a9dedf0783f117404d65f6040eb30f921f318379f715071f83c806fdcc9"),
}
HEADER = ("sample case_id route exit preview_exit stdout preview_stdout stderr preview_stderr "
          "account_home preview_home tree_equal tables preview_tables backups preview_backups "
          "preview_state preview_inventory preview_projection_sha256").split()
LIMITS = "UID_MIN 1000\nUID_MAX 1010\nGID_MIN 1000\nGID_MAX 1010\n"
PARENT_REJECTION = {"b01", "b02", "b03", "b04", "b05", "b07", "b11", "b13"}


def inputs():
    digest = sha256(b"".join(sha256((SOURCE / (s + ".tsv")).read_bytes()).digest()
                             for s in SERIES))
    require(digest.hexdigest() == PIN, "review original home captures")
    for series, count in zip(SERIES, (30, 24, 16, 18)):
        cases = rows(series + ".tsv")
        require(len(cases) == count, series)
        for row in cases:
            label = row["sample"]
            if label in SUPPLEMENT:
                which, digest = SUPPLEMENT[label]
                row[which + "_sha256"] = digest
            row["case_id"] = select(series, row)
            yield row


def route(label):
    if label in ("mv04", "rm04"):
        return "other-owner"
    if label == "mv11":
        return "syntax-only"
    if label in ("mv03", "rm03"):
        return "bound-missing"
    if label in ("rm01", "rm02"):
        return "quarantine"
    return "managed" if label.startswith(("mv", "rm")) else "log-disabled"


def expected(row):
    label = row["sample"]
    if label.startswith("c") or label == "h13":
        return 1  # AH-04 always precedes reading a template.
    if label in PARENT_REJECTION:
        return 12
    if label in ("b06", "b14", "mv07", "mv11"):
        return 2  # multi-component or outside the single-leaf projection
    if label in {"h12", "h14", "h15", "h21", "h22", "h24", "h25", "h26", "mv03", "rm03"}:
        return 12
    return int(row["exit"])


def write(path, data, mode=0o600):
    path.write_bytes(data)
    path.chmod(mode)


def mkdir(path, mode=0o700):
    path.mkdir(mode=mode)
    path.chmod(mode)


def config(row):
    # Preserve every assignment (including duplicates) and its order.
    if row["sample"].startswith("c"):
        def lines(key):
            original = row["initial_" + key]
            later = row["append_" + key]
            return (original + ("" if later == "-" else ";" + later)).replace(";", "\n") + "\n"
        return lines("login_defs").replace("=", " "), lines("useradd") + "LOG_INIT=no\n"
    login = LIMITS + f"CREATE_HOME {row['create_home']}\nUMASK {row['umask']}\n"
    if row["home_mode"] != "-":
        login += "HOME_MODE " + row["home_mode"] + "\n"
    preset = row["preset"]
    home = "/home/projects" if preset == "base" else "/home"
    user = f"HOME={home}\nSHELL=/bin/sh\nGROUP=1000\n"
    if preset != "implicit":
        user += "SKEL=/etc/absent\n" if preset == "configured" else "SKEL=/etc/skel\n"
    user += "CREATE_MAIL_SPOOL=no\nLOG_INIT=no\n"
    if preset == "missing":  # h13, same extra line as linux_home.sh
        user += "SKEL=/etc/absent\n"
    return login, user


def creation(root, row):
    preset = row["preset"]
    login, user = config(row)
    write(root / "login.defs", login.encode("ascii"))
    write(root / "default/useradd", user.encode("ascii"))
    # linux_home.sh byte markers, modes and existing destination objects.
    first = root / "etc/skel"
    alt = root / "etc/alt"
    mkdir(alt)
    write(alt / "item", b"alternate\n", 0o644)
    if preset != "implicit":
        mkdir(first)
        mkdir(first / "sub", 0o750)
        write(first / "sub/file", b"nested\n", 0o755)
        write(first / ".note", b"\x00A\xffB", 0o640)
    if row["sample"].startswith("c"):
        return
    home = root / "home"
    if preset == "blank":
        mkdir(root / "etc/empty")
    elif preset in ("occupied", "same", "link"):
        prior = home / ("prior" if preset == "link" else "sample")
        mkdir(prior, 0o711)
        write(prior / "kept", b"kept\n", 0o644)
    elif preset == "leaf":
        write(home / "sample", b"kept\n", 0o644)
    elif preset in ("parent", "nested"):
        mkdir(home / "projects", 0o711)
        if preset == "nested":
            mkdir(home / "projects/group", 0o750)
    elif preset == "file":
        write(home / "projects", b"kept", 0o644)
    if preset in ("link", "absent_link"):
        (home / "sample").symlink_to("prior")


def managed(bindir, root, row):
    # Create the managed source by delivery, never by claiming an existing path.
    prepare(bindir, root, "groupadd", "-g", "1002", "aux")
    write(root / "login.defs", (LIMITS + "CREATE_HOME no\nUSERGROUPS_ENAB no\n"
                                 "HOME_MODE 0750\n").encode("ascii"))
    write(root / "default/useradd",
          b"LOG_INIT=no\nCREATE_MAIL_SPOOL=no\nGROUP=1000\nSHELL=/bin/sh\n")
    preset = row["preset"]
    src = root / "etc/skel"
    mkdir(src)
    if preset in ("tree", "occupied", "leaf"):
        mkdir(src / "deep", 0o755)
        write(src / "file", b"sample\n", 0o644)
        write(src / "deep/.note", b"child\n", 0o644)
    prepare(bindir, root, "useradd", "-m", "-N", "-g", "1000", "-u", "1000", "outer")
    moved = root / "home/moved"
    if preset == "missing":
        (root / "home/outer").rename(root / "held")
    elif preset == "occupied":
        mkdir(moved, 0o755)
        write(moved / "kept", b"kept\n", 0o644)
    elif preset == "leaf":
        write(moved, b"kept\n", 0o644)


def tree(path):
    """Relative names, modes, markers and local object identities. Never traverse a link."""
    out = {}
    def visit(node):
        st = node.lstat()
        require(st.st_uid == os.geteuid(), "unexpected owner")
        mode = f"{stat.S_IMODE(st.st_mode):04o}"
        children = ()
        if stat.S_ISDIR(st.st_mode):
            kind, data = "d", "-"
            children = node.iterdir()
        elif stat.S_ISLNK(st.st_mode):
            kind, mode, data = "l", "-", os.readlink(node)
        else:
            require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "unexpected entry")
            kind, data = "f", sha256(node.read_bytes()).hexdigest()
        out[node.relative_to(path).as_posix()] = (kind, mode, data, st.st_dev, st.st_ino)
        for child in children:
            visit(child)
    visit(path)
    return out


def projected(nodes):
    # Ownership and platform-dependent permission bits on a symlink are
    # outside the comparison. The target itself is checked without following.
    return {k: value[:3] for k, value in nodes.items() if k != "."}


def reference(row):
    files = row["files_sha256"]
    hashes = {} if files == "-" else dict(s.split("=") for s in files.split(";"))
    nodes = row["nodes_path_type_uid_gid_mode"]
    expected = {}
    for item in [] if nodes == "-" else nodes.split(";"):
        key, kind, _, _, mode = item.split(":")
        if kind == "l":
            expected[key] = (kind, "-", row["link_target"])
        else:
            expected[key] = (kind, mode, hashes.pop(key) if kind == "f" else "-")
    require(not hashes, "unbound marker")
    return expected


def life_node(nodes, at):
    if at not in nodes:
        return "absent"
    kind, mode, _ = nodes[at]
    if kind == "f":
        return "leaf"
    require(kind == "d", "unexpected lifecycle node")
    # The lifecycle marker is a bit mask from the original fixture.
    flags = 0
    for i, (file, data) in enumerate((("file", b"sample\n"), ("deep/.note", b"child\n"),
                                      ("kept", b"kept\n"))):
        key = at + "/" + file
        if key in nodes:
            require(nodes[key][2] == sha256(data).hexdigest(), "changed lifecycle marker")
            flags |= 1 << i
    return f"{mode[1:]}:{flags}"


def check_managed(root, row, source, nodes):
    case = row["sample"]
    retired = list(root.glob(".acct.retired.*"))
    quarantine = case in ("rm01", "rm02")
    require(len(retired) == int(quarantine), case + " retirement count")
    path = root / "home/outer"
    if quarantine:
        path = retired[0]
        require(re.fullmatch(r"\.acct\.retired\.[0-9a-f]{16}", path.name), case)
    elif row["preset"] == "missing":
        path = root / "held"
    elif case in ("mv01", "mv02"):
        path = root / "home/moved"
    require(tree(path) == source, case + " source identity or bytes changed")
    if case == "mv11":
        return "?"
    target = "missing/moved" if case == "mv07" else "moved"
    pair = (life_node(nodes, "outer"), life_node(nodes, target))
    return yes(pair == tuple(row[k].split(":", 2)[-1] for k in ("old_node", "new_node")))


def yes(condition):
    return "yes" if condition else "no"


def duplicate(row):
    login, user = config(row)
    for path, text, sep in (("login.defs", login, " "), ("default/useradd", user, "=")):
        seen = {}
        for line, value in enumerate(text.splitlines(), 1):
            key = value.split(sep, 1)[0]
            if key in seen:
                return (f"{path}: duplicate {key} at line {line} (related line {seen[key]})\n"
                        "Workspace or transaction check failed.\n").encode("ascii")
            seen[key] = line
    raise ValueError("missing duplicate in " + row["sample"])


def inventory(bindir, root, active, retired, unmatched):
    p = run(bindir, root, "acct-fsck", "--homes")
    text = p.stderr if unmatched else p.stdout
    require(p.returncode == (2 if unmatched else 0) and not (p.stdout if unmatched else p.stderr),
            "inventory status")
    match = re.fullmatch(rb"epoch=(\d+) active=(\d+) retired=(\d+) unmatched=(\d+)\n", text)
    require(match and tuple(map(int, match.groups()[1:])) == (active, retired, unmatched),
            "inventory projection")
    return f"{active}:{retired}:{unmatched}"


def tables(root):
    result = {}
    for name in FILES_MASK:
        for key in (name, name + "-"):
            path = root / key
            st = path.lstat()
            require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid(), "unexpected table")
            result[key] = (st.st_ino, path.read_bytes())
        require(result[name][1] == result[name + "-"][1], "wrong table backup")
    return result


def check_tables(root, label, original, rc, creating):
    actual = tables(root)
    if rc or label == "mv10":
        require(actual == original, label + " replaced table or backup")
    def changed(suffix):
        return mask(k for k in FILES_MASK if original[k + suffix][1] != actual[k + suffix][1])
    tables_mask, backups = changed(""), changed("-")
    expected_mask = "-" if rc or label == "mv10" else (
        "PH" if creating or label.startswith("rm") else "P")
    require(tables_mask == backups == expected_mask, label + " table/backup mask")
    who, uid = (b"sample", b"1001") if creating else (b"outer", b"1000")
    fields = [v.split(b":") for v in actual["passwd"][1].splitlines()
              if v.startswith(who + b":")]
    require(len(fields) <= 1 and (not fields or fields[0][2:4] == [uid, b"1000"]), label)
    current = fields[0][5].decode("ascii") if fields else "-"
    if not creating:
        for key in ("passwd", "shadow"):
            wanted = original[key][1]
            if label in ("rm01", "rm02", "rm06"):
                wanted = b"".join(x for x in wanted.splitlines(True) if not x.startswith(b"outer:"))
            elif key == "passwd" and label in ("mv01", "mv02", "mv12"):
                wanted = wanted.replace(b":/home/outer:", b":/home/moved:")
            require(wanted == actual[key][1], label + " unexpected record changes")
    return current, tables_mask, backups


def exercise(bindir, root, row):
    case = row["sample"]
    is_create = case[0] in "hbc"
    for cmd in (("acct-init",), ("groupadd", "-g", "1000", "base")):
        prepare(bindir, root, *cmd)
    for name in ("home", "default", "etc"):
        mkdir(root / name)
    args = row["command"].removeprefix("./tools/").split()
    if is_create:
        require(args[:2] == ["useradd", "-l"], case + " unsupported adaptation")
        args.pop(1)
        creation(root, row)
    else:
        require(args[0] in ("usermod", "userdel"), case + " lifecycle command")
        managed(bindir, root, row)
        source = tree(root / ("held" if row["preset"] == "missing" else "home/outer"))
    original = tables(root)
    state = root / ".acct.state"
    receipt = state.read_bytes()
    home = root / "home"
    before = tree(home)
    configs = (tree(root / "default"), tree(root / "etc"), (root / "login.defs").read_bytes())
    p = run(bindir, root, *args)
    require(p.returncode == expected(row) and bool(p.stderr) == bool(p.returncode) and
            bool(p.stdout) == (case == "mv10"), case + " exit or streams")
    if case in SUPPLEMENT:
        require(stream(row, "stdout") == inspect(p.stdout) and
                stream(row, "stderr") == inspect(p.stderr), case + " original streams")
    current, changed, backups = check_tables(root, case, original, p.returncode, is_create)
    after = tree(home)
    nodes = projected(after)
    if p.returncode or case in ("mv10", "mv12", "rm06"):
        require(before == after, case + " changed a retained tree")
    if case in ("rm01", "rm02"):
        require(not nodes, case + " unretired objects")
    if case in ("mv01", "mv02"):
        require(all(path.split("/")[0] == "moved" for path in nodes), case + " old or extra tree")
    require(configs == (tree(root / "default"), tree(root / "etc"),
                        (root / "login.defs").read_bytes()), case + " template/config changed")
    require(all(not os.path.lexists(root / n) for n in
                (".acct.prepared", ".acct.decision", ".acct.home")), case + " incomplete")
    if case.startswith("c") or case == "h13":
        require(p.returncode == 1 and p.stderr == duplicate(row), case + " duplicate setting")
    if case in PARENT_REJECTION:
        reason = b"unavailable" if case == "b11" else b"missing"
        require(p.stderr == b"useradd: home parent " + reason + b", account not committed.\n",
                case + " parent diagnostic")
    if is_create:
        require(all(after.get(k) == obj for k, obj in before.items()), case + " changed preset")
        comparison = yes(nodes == reference(row))
        if not p.returncode:
            require(current == row["account_home"] and comparison == "yes", case + " wrong home")
        else:
            require(current == "-", case + " refused but account created")
        active = int(bool(not p.returncode and before != after))
        retired = unmatched = 0
    else:
        comparison = check_managed(root, row, source, nodes)
        active = int(case not in ("mv12", "rm01", "rm02", "rm06"))
        retired = int(case in ("rm01", "rm02"))
        unmatched = int(case in ("mv03", "rm03"))
    changed_state = state.read_bytes()
    # A changed bookkeeping file is not, on its own, an OLD/NEW receipt.
    recorded = p.returncode in (0, 12) and case not in PARENT_REJECTION
    require((receipt != changed_state) == recorded, case + " unexpected issuance")
    summary = inventory(bindir, root, active, retired, unmatched)
    require(changed_state == state.read_bytes(), "inventory updated state")
    signature = sha256(repr(sorted(nodes.items())).encode("ascii")).hexdigest()
    return p, [current, comparison, changed, backups, yes(receipt != changed_state), summary, signature]


def replay(bindir):
    for name in ("useradd", "usermod", "userdel", "acct-init", "groupadd", "acct-fsck"):
        path = bindir / name
        require(path.is_file() and not path.is_symlink(), "require private preview " + name)
    output = io.StringIO()
    writer = csv.writer(output, delimiter="\t", lineterminator="\n")
    writer.writerow(HEADER)
    for row in inputs():
        sample = row["sample"]
        kind = route(sample)
        target = row["account_home"] if row["account_home"] != "absent" else "-"
        changes = row.get("changes", "").split(",")
        reference_mask = mask(changes) if "changes" in row else "?"
        reference_backup = mask(x[:-1] for x in changes if x.endswith("-")) if "changes" in row else "?"
        base = [sample, row["case_id"], kind, row["exit"]]
        if kind == "other-owner":
            writer.writerow([*base, "-", stream(row, "stdout"), "-", stream(row, "stderr"), "-",
                             target, "-", "-", reference_mask, "-", reference_backup, "-", "-", "-", "-"])
            continue
        with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="home-pair-") as directory:
            p, details = exercise(bindir, Path(directory), row)
        home, shape, modified, backups, status, inventory_row, digest = details
        writer.writerow([*base, p.returncode, stream(row, "stdout"), inspect(p.stdout),
                         stream(row, "stderr"), inspect(p.stderr), target, home, shape, reference_mask,
                         modified, reference_backup, backups, status, inventory_row, digest])
    return output.getvalue().encode("ascii")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--tsv", action="store_true")
    args = parser.parse_args()
    data = replay(args.bin.resolve())
    if args.tsv:
        sys.stdout.buffer.write(data)
    else:
        require(data == TABLE.read_bytes(), "home comparison changed")
        print("86 private home replays, 2 different-owner cases excluded from 88 originals")
