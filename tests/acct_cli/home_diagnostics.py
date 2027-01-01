"""AH-01/02/04/05. Only opaque reasons may leave the private workspace."""
import argparse
from pathlib import Path
import subprocess
import tempfile


PARENT = b"useradd: home parent missing, account not committed.\n"
TEMPLATE = b"useradd: template missing, account not committed.\n"
OCCUPIED = b"useradd: target occupied, account not committed.\n"
GENERIC = b"Account not committed. Home directory checks or authorization failed.\n"
NAME = "isolated123"


def check(condition, label):
    if not condition:
        raise ValueError(label)


def exercise(bindir, space):
    commands = 0

    def run(tool, *args, code=0, reason=None):
        nonlocal commands
        commands += 1
        p = subprocess.run([bindir / tool, "--workspace", space, *args],
                           cwd=space, input=b"", capture_output=True, timeout=15)
        check(p.returncode == code, f"case {commands}: exit {p.returncode}, expected {code}")
        if reason is not None:
            check(not p.stdout and p.stderr == reason, f"case {commands}: diagnostic")
        elif code:
            check(not p.stdout and p.stderr and p.stderr not in (PARENT, TEMPLATE, OCCUPIED),
                  f"case {commands}: classified before directory checks")

    def files():
        tables = ("passwd", "shadow", "group", "gshadow")
        return {p.name: (p.stat().st_ino, p.read_bytes()) for p in space.iterdir()
                if p.name.rstrip("-") in tables}

    def refuse(reason, code=12):
        run("useradd", "-m", "-d", "/home/chosen", "-k", "/etc/variant", NAME,
            code=code, reason=reason)
        check(files() == baseline and not (space / ".acct.home").exists() and
              not (space / ".acct.decision").exists() and not (space / ".acct.prepared").exists(),
              f"case {commands}: changed tables or pending tree")

    run("acct-init")
    baseline = files()
    home, etc = space / "home", space / "etc"
    leaf, template = home / "chosen", etc / "variant"

    # Invalid configuration wins even over an absent work tree.
    config = space / "login.defs"
    config.write_text("HOME_MODE 0700\nHOME_MODE 0700\n")
    config.chmod(0o600)
    state = (space / ".acct.state").read_bytes()
    refuse(None, code=1)
    check((space / ".acct.state").read_bytes() == state, "duplicate settings reserved an ID")
    config.unlink()

    refuse(PARENT)
    check(not home.exists() and not etc.exists(), "unrequested parent creation")
    home.symlink_to("missing", target_is_directory=True)
    refuse(GENERIC)
    home.unlink()
    home.mkdir(mode=0o700)
    home.chmod(0o750)
    refuse(GENERIC)
    home.chmod(0o700)
    refuse(TEMPLATE)
    etc.mkdir(mode=0o700)
    refuse(TEMPLATE)

    # An occupied target has priority over the absence of a template. Do
    # not inspect what a link points to, or replace any existing object.
    leaf.symlink_to("missing")
    refuse(OCCUPIED)
    check(leaf.is_symlink(), "replaced link")
    leaf.unlink()
    leaf.write_bytes(b"sentinel")
    refuse(OCCUPIED)
    check(leaf.read_bytes() == b"sentinel", "replaced regular file")
    leaf.unlink()
    leaf.mkdir(mode=0o700)
    refuse(OCCUPIED)
    leaf.rmdir()

    template.symlink_to("missing", target_is_directory=True)
    refuse(GENERIC)
    template.unlink()
    template.mkdir(mode=0o700)
    template.chmod(0o755)
    refuse(GENERIC)
    template.chmod(0o700)
    (template / "alias").symlink_to("missing")
    refuse(GENERIC)
    (template / "alias").unlink()
    run("useradd", "-m", "-d", "/home/chosen", "-k", "/etc/variant", NAME, reason=b"")
    check(leaf.is_dir() and not leaf.is_symlink(), "valid delivery missing")
    run("acct-fsck")
    print(f"home diagnostics: {commands} private workspace processes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        exercise(args.bin.resolve(), Path(tmp))
