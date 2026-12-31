"""Check logical membership and bounded physical group files in private workspaces."""
import argparse
from pathlib import Path
import subprocess
import tempfile


def require(ok, message):
    if not ok:
        raise ValueError(message)


def exercise(bindir, root, core, gshadow):
    count = 0
    tables = ["passwd", "shadow", "group"] + (["gshadow"] if gshadow else [])
    users = [f"member{i}" for i in range(10)]

    def state():
        return {name: (space / name).read_bytes() for t in tables for name in (t, t + "-")}

    def run(tool, *args, code=0, diagnostic=None):
        nonlocal count
        count += 1
        old = state() if code else None
        p = subprocess.run([bindir / tool, "--workspace", space, *args], cwd=root,
                           input=b"", capture_output=True, timeout=10)
        require(p.returncode == code, f"{tool} case {count} expected {code} got {p.returncode}")
        if diagnostic is not None:
            require(p.stderr == diagnostic, f"wrong split diagnostic {count}")
        if code:
            require(p.stderr and not p.stdout and old == state(), f"partial change {count}")
        elif tool != "acct-fsck":
            require(not p.stderr, f"unexpected diagnostic {count}")
        now = state()
        require(all(now[t] == now[t + "-"] for t in tables), f"divergent companion {count}")
        require((space / "gshadow").exists() == gshadow, "gshadow profile changed")

    def limit(n):
        login = space / "login.defs"
        login.write_text(f"MAX_MEMBERS_PER_GROUP {n}\n")
        login.chmod(0o600)

    def setup(n):
        space.mkdir(mode=0o700)
        run("acct-init")
        limit(n)
        run("groupadd", "-g", "3000", "shared")
        for user in users:
            run("useradd", "-M", "-g", "shared", user)

    def rows(table):
        return [line.split(":") for line in (space / table).read_text().splitlines()]

    def expect(name, gid, members, n, admins=""):
        group = rows("group")
        positions = [i for i, row in enumerate(group) if row[0] == name]
        width = n or 64
        chunks = [members[i:i + width] for i in range(0, len(members), width)] or [[]]
        require(positions and positions == list(range(positions[0], positions[0] + len(chunks))),
                f"nonconsecutive or missing fragments {count}")
        require([group[i] for i in positions] ==
                [[name, "x", str(gid), ",".join(chunk)] for chunk in chunks],
                f"fragment header or membership {count}")
        require(all(row[0] == name for row in group if row[2] == str(gid)), "shared GID")
        if gshadow:
            actual = [row[2:] for row in rows("gshadow") if row[0] == name]
            require(actual == [[admins, ",".join(members)]], f"gshadow membership {count}")

    space = root / "actions"
    setup(2)
    run("groupadd", "-g", "2020", "-U", ",".join(users[:5]), "panel")
    expect("panel", 2020, users[:5], 2)
    run("groupmod", "-a", "-U", "member1,member4,member5,member5", "panel")
    expect("panel", 2020, users[:6], 2)
    run("groupmod", "-a", "-U", "member6,absent", "panel", code=10)
    run("groupmod", "-g", "3000", "panel", code=4)
    run("groupadd", "-g", "2020", "-o", "duplicate", code=2)
    run("groupmod", "-U", "member1", "--users", "member2", "panel", code=2)
    run("groupmod", "-U", ",,,", "panel", code=2)
    run("usermod", "-g", "panel", "member9")
    run("groupmod", "-g", "2030", "-n", "board", "panel")
    require(all(row[0] != "panel" for row in rows("group")), "old group fragment")
    require([row[3] for row in rows("passwd") if row[0] == "member9"] == ["2030"],
            "stale primary group")
    expect("board", 2030, users[:6], 2)
    run("groupdel", "board", code=8)
    run("usermod", "-r", "-G", "board", "member1")
    run("usermod", "-l", "renamed", "member4")
    members = ["member0", "member2", "member3", "renamed", "member5"]
    expect("board", 2030, members, 2)
    if not core:
        run("grpck", "-r")
        run("grpck", "-s")
        gids = [int(row[2]) for row in rows("group")]
        require(gids == sorted(gids), "physical group order")
        if gshadow:
            require([r[0] for r in rows("gshadow")] == ["root", "board", "shared"],
                    "paired logical group order")
            run("gpasswd", "-A", "member6", "board")
            expect("board", 2030, members, 2, "member6")
            run("gpasswd", "-A", "", "board")
        run("gpasswd", "-a", "member7", "board")
        expect("board", 2030, members + ["member7"], 2)
        run("gpasswd", "-d", "member7", "board")
    run("acct-fsck")
    # A new limit alone does not rewrite old fragments. A no-op and a
    # configuration-only transaction must also preserve the physical bytes.
    previous = state()["group"]
    limit(3)
    if not core:
        # The input still uses the persisted width of two. It remains
        # valid before the next real group change adopts a width of three.
        candidate = space / "candidate"
        candidate.mkdir(mode=0o700)
        pair = ["candidate/group"] + (["candidate/gshadow"] if gshadow else [])
        for name in pair:
            original = space / Path(name).name
            (space / name).write_bytes(original.read_bytes())
            (space / name).chmod(original.stat().st_mode & 0o777)
        before = state()
        run("grpck", "-r", *pair)
        require(before == state() and (candidate / "group").read_bytes() == previous,
                "read-only candidate changed data")
        # A newly configured width cannot reinterpret a persisted source.
        template = b"board:x:2030:"
        fragments = [line for line in previous.splitlines(True) if line.startswith(template)]
        joined = b"".join(fragments)
        for replacement, expected in (
            (template + b"member0,member2,member3\n" + template + b"renamed,member5\n",
             b"line unknown, field 4. Invalid list or layout."),
            (joined.replace(b"member3", b"member0"), b"line 3, field 4. Duplicate entry."),
            (joined.replace(b":2030:", b":2031:", 1), b"line 3, field 3. Unresolved reference."),
        ):
            marked = previous.replace(joined, replacement)
            require(marked != previous, "unchanged malformed candidate")
            (candidate / "group").write_bytes(marked)
            run("grpck", "-r", *pair, code=2,
                diagnostic=b"Candidate table group, " + expected + b"\n")
            require((candidate / "group").read_bytes() == marked, "candidate rewritten")
        (candidate / "group").write_bytes(previous)
    (space / "default").mkdir(mode=0o700)
    run("useradd", "-D", "-b", "/home")
    run("usermod", "-c", "metadata", "member2")
    run("groupmod", "-g", "2030", "board")
    run("acct-fsck")
    require(state()["group"] == previous, "repartitioned without a group change")
    run("userdel", "renamed")
    members.remove("renamed")
    expect("board", 2030, members, 3)
    limit(64)
    run("groupmod", "-a", "-U", "member6", "board")
    expect("board", 2030, members + ["member6"], 64)
    limit(1)
    run("groupmod", "-U", ",".join(users[:3]), "board")
    expect("board", 2030, users[:3], 1)
    limit(0)
    run("groupmod", "-a", "-U", "member3", "board")
    expect("board", 2030, users[:4], 0)
    limit(65)
    run("groupmod", "-U", "", "board", code=1)
    limit(2)
    run("groupmod", "-U", "", "board")
    expect("board", 2030, [], 2)
    run("acct-fsck")

    # Four single rows (root, shared and two empty groups) plus sixty
    # fragments. The rejected 65th physical row is not a logical GID conflict.
    space = root / "capacity"
    setup(1)
    for i in range(6):
        run("groupadd", "-g", str(4000 + i), "-U", ",".join(users), f"set{i}")
        expect(f"set{i}", 4000 + i, users, 1)
    run("groupadd", "emptyone")
    run("groupadd", "emptytwo")
    require(len(rows("group")) == 64 and (not gshadow or len(rows("gshadow")) == 10),
            "physical limit or logical count")
    run("groupadd", "overflow", code=1)
    run("groupmod", "-U", "member0,member1", "emptyone", code=1)
    run("acct-fsck")
    limit(0)
    run("groupadd", "compressed")
    require(len(rows("group")) == 11, "failed to reflow after lifting the limit")
    for i in range(6):
        expect(f"set{i}", 4000 + i, users, 0)
    run("acct-fsck")
    print(f"split groups: {count} process checks, core={core}, gshadow={gshadow}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--core", action="store_true")
    parser.add_argument("--gshadow", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="acct-groups-") as tmp:
        exercise(args.bin.resolve(), Path(tmp).resolve(), args.core, args.gshadow)
