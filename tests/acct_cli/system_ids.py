"""Non-forced synthetic system IDs. The separate -r -f grant stays disabled."""

import argparse
from pathlib import Path
import subprocess
import tempfile


def require(ok, message):
    if not ok:
        raise ValueError(message)


def exercise(folder, work, gshadow):
    count = 0
    tables = ("passwd", "shadow", "group", "gshadow") if gshadow else ("passwd", "shadow", "group")

    def files():
        return {name: (space / name).read_bytes()
                for name in [*tables, *(t + "-" for t in tables), ".acct.state"]}

    def run(tool, *args, code=0):
        nonlocal count
        count += 1
        before = files() if code else None
        result = subprocess.run([folder / tool, "--workspace", space, *args], cwd=work,
                                input=b"", capture_output=True, timeout=10)
        require(result.returncode == code, f"{tool} case {count}: expected {code}, got {result.returncode}")
        if code:
            require(result.stderr and not result.stdout and before == files(),
                    f"{tool} case {count}: rejection changed data or unexpected diagnostic")
        else:
            require(not result.stderr, f"{tool} case {count}: unexpected diagnostic")

    def row(table, name):
        found = [line.split(":") for line in (space / table).read_text().splitlines()
                 if line.startswith(name + ":")]
        require(len(found) == 1, "missing or duplicate target")
        return found[0]

    # Enumerate all occupancies independently of the implementation. The
    # original -r -f samples have a different grant and are not replayed.
    pool = set(range(995, 1000))
    for mask in range(32):
        space = work / f"mask-{mask}"
        space.mkdir(mode=0o700)
        run("acct-init")
        used = {gid for gid in pool if mask & (1 << (gid - 995))}
        for gid in sorted(used):
            run("groupadd", "-r", "-g", str(gid), f"used{gid}")
        run("groupadd", "-r", "-f", "trial", code=2)
        if used == pool:
            run("groupadd", "-r", "trial", code=4)
            run("useradd", "-r", "unavailable", code=4)
        else:
            free = pool - used
            lower = {value for value in free if value < min(used, default=1000)}
            expected = max(lower or free)
            run("groupadd", "--system", "trial")
            require(row("group", "trial")[2] == str(expected), f"system selection mask {mask}")
            if gshadow:
                require(row("gshadow", "trial")[2:] == ["", ""], "unexpected companion")
        run("acct-fsck")

    space = work / "identities"
    space.mkdir(mode=0o700)
    run("acct-init")
    run("groupadd", "-g", "1000", "regular")
    run("groupadd", "-r", "-g", "997", "service")
    run("groupadd", "-r", "-g", "997", "duplicate", code=4)
    run("groupadd", "-r", "-g", "1000", "cross", code=4)
    run("groupadd", "-r", "-K", "GID_MIN=1001", "cross", code=2)
    run("groupadd", "-r", "-f", "service", code=2)
    run("groupadd", "-f", "service", code=4)
    run("groupmod", "-g", "1001", "service", code=4)
    run("groupmod", "-g", "998", "regular", code=4)
    run("useradd", "-r", "-u", "1001", "invalid", code=4)
    run("useradd", "-r", "-g", "regular", "invalid", code=6)
    run("useradd", "-r", "-f", "10", "invalid", code=2)
    run("useradd", "-r", "-e", "2030-01-01", "invalid", code=2)
    run("useradd", "--system", "worker")
    require(row("passwd", "worker")[2:4] == ["999", "999"], "private system IDs")
    require(not any(row("shadow", "worker")[3:8]), "ordinary age defaults on system account")
    run("usermod", "-u", "1010", "worker", code=4)
    run("useradd", "-r", "-u", "996", "-g", "service", "helper")
    require(row("passwd", "helper")[2:4] == ["996", "997"], "named system group")
    run("useradd", "-u", "996", "invalid", code=4)
    run("useradd", "-g", "service", "invalid", code=6)
    run("acct-fsck")
    print(f"system IDs: 32 occupancies, {count} process checks, gshadow={gshadow}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--core", action="store_true")
    parser.add_argument("--gshadow", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="acct-ids-") as tmp:
        exercise(args.bin.resolve(), Path(tmp).resolve(), args.gshadow)


if __name__ == "__main__":
    main()
