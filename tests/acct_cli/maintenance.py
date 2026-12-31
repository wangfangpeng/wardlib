"""Cross-process receipts, paired sorting and boundary checks in a private directory."""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def run_checks(args, root):
    base = args.bin.resolve(strict=True)
    expected = set("acct-init acct-fsck acct-status acct-events acct-preflight acct-op "
                   "groupadd groupdel groupmod useradd userdel usermod chage chpasswd faillock".split())
    if not args.core:
        expected.update(("gpasswd", "pwck", "grpck"))
    require({p.name for p in base.iterdir()} == expected and
            all(p.is_file() and not p.is_symlink() and not (p.stat().st_mode & 0o6000)
                for p in base.iterdir()), "unexpected executable tree or privilege bits")
    work = root / "state"
    work.mkdir(mode=0o700)
    alias = root / "alias"
    alias.symlink_to(work, target_is_directory=True)
    calls = 0

    def command(tool, *rest, status=0, where=work, data=b""):
        nonlocal calls
        calls += 1
        result = subprocess.run([base / tool, "--workspace", where, *rest],
                                cwd=root, input=data, capture_output=True, timeout=10)
        require(result.returncode == status, f"{tool} #{calls} exit {result.returncode}")
        require(b"synthetic-batch" not in result.stdout + result.stderr, "input leaked")
        return result.stdout

    def stable():
        return {item.name: item.read_bytes() for item in work.iterdir()}

    def keys(table):
        return [row.split(":")[0] for row in (work / table).read_text().splitlines()]

    command("acct-init", where=alias, status=1)
    require(not list(work.iterdir()), "initialized a linked path")
    command("acct-init")
    before = stable()
    command("acct-init", status=1)
    command("acct-fsck", where=alias, status=1)
    command("acct-fsck", where=work / ".." / "state", status=1)
    require(stable() == before, "unexpected initialization")
    require(command("acct-events") == b"", "unexpected initial event")
    command("groupadd", "-g", "3301", "orchard")
    command("groupadd", "-g", "2103", "harbor")
    first = command("acct-events")
    require(re.fullmatch(rb"[0-9a-f]{32} epoch=2 tables=\d+ changes=1\n", first), "event format")
    number = first[:32].decode()
    before = stable()
    require(command("acct-op", number) == b"NEW epoch=2\n", "receipt readback")
    command("acct-op", "--failure", number, status=1)
    command("acct-op", "--import", number, status=1)
    command("acct-op", number[:-1], status=2)
    command("acct-events", "--ack", status=2)
    command("acct-events", "--ack", "0" * 32, status=1)
    require(command("acct-events") == first and stable() == before, "changed by unrelated ACK")
    command("acct-events", "--ack", number)
    second = command("acct-events")
    require(second and second != first, "new delivery hidden")
    command("acct-events", "--ack", number, status=1)
    require(command("acct-events") == second, "stale acknowledgment consumed another delivery")
    command("acct-events", "--ack", second[:32].decode())
    require(command("acct-events") == b"", "acknowledgment lost on reopen")
    command("useradd", "-u", "3401", "-g", "orchard", "blue")
    command("useradd", "-u", "2203", "-g", "harbor", "gold")
    before = stable()
    report = command("acct-preflight")
    for name, category in (("root", "root"), ("blue", "regular")):
        status = command("acct-status", name)
        require(f"class={category} ".encode() in status and b"failure_lock=0" in status and
                b"blue" not in status, "lifecycle summary")
    command("acct-status", "absent", status=6)
    require(b"marked=3 " in report and b"history_rows=3 " in report and
            b"blue" not in report and b"gold" not in report, "unbounded inventory")
    for data, status in ((b"blue:synthetic-batch\n", 1), (b"", 2),
                         (b"blue:synthetic-batch", 2), (b"blue:\0\n", 2),
                         (b"blue:" + b"." * 129 + b"\n", 2)):
        command("chpasswd", "-e", data=data, status=status)
    require(stable() == before, "unapproved migration changed state")
    if not args.core:
        command("pwck", "-s")
        command("grpck", "--sort")
        require(keys("passwd") == keys("shadow") == ["root", "gold", "blue"], "user sort")
        require(keys("group") == ["root", "harbor", "orchard"], "group sort")
        if args.gshadow:
            require(keys("gshadow") == keys("group"), "paired group sort")
        epoch = command("acct-fsck")
        command("pwck", "--sort")
        command("grpck", "-s")
        require(command("acct-fsck") == epoch, "no-op sort advanced epoch")
    for table in ["group", "passwd", "shadow"] + (["gshadow"] if args.gshadow else []):
        require((work / table).read_bytes() == (work / (table + "-")).read_bytes(),
                "backup no longer in the same epoch")
    command("acct-fsck")
    # Unrelated data under a reserved spelling is never a cleanup permit.
    unrelated = work / ".acct.home"
    unrelated.mkdir(mode=0o700)
    command("acct-fsck", status=1)
    require(unrelated.is_dir(), "retired an unbound directory")
    unrelated.rmdir()
    command("acct-fsck")
    before = stable()
    (work / "group-").write_bytes(b"damaged\n")
    command("acct-fsck", status=1)
    command("groupadd", "another", status=1)
    after = stable()
    require(set(after) == set(before) and
            all(after[p] == before[p] for p in before if p != "group-"), "damage propagated")
    print(f"maintenance checks passed ({calls} invocations)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--core", action="store_true")
    parser.add_argument("--gshadow", action="store_true")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as private:
        run_checks(options, Path(private).resolve())
