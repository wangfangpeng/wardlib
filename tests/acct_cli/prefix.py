"""Seven tools, separated and attached prefix. Only the synthetic inner root may change."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def require(ok, message):
    if not ok:
        raise ValueError(message)


def snapshot(root):
    return {p.name: (p.stat().st_ino, p.stat().st_mode, p.read_bytes())
            for p in root.iterdir() if p.is_file()}


def exercise(bindir, top, core, gshadow, attached):
    outer = top / "outer"
    image = outer / "image"
    inner = image / "etc"
    outer.mkdir(mode=0o700)
    count = 0

    def run(tool, *args, code=0, root=outer):
        nonlocal count
        count += 1
        if attached and len(args) >= 2 and args[0] in ("-P", "--prefix"):
            args = ("--prefix=" + args[1], *args[2:])
        p = subprocess.run([bindir / tool, "--workspace", root, *args],
                           cwd=top, input=b"", capture_output=True, timeout=10)
        require(p.returncode == code, f"{tool} case {count} expected {code}, got {p.returncode}")
        if code:
            require(p.stderr and not p.stdout, f"{tool} invalid failure streams")
            if code == 3:
                require(p.stderr == b"Invalid account or option value.\n", "prefix diagnostic")
        return p.stdout

    run("acct-init")
    run("groupadd", "-g", "2004", "team")
    run("useradd", "-g", "team", "-u", "2004", "inner")
    outer_state = snapshot(outer)
    # p08 is a lexical error, even before any workspace or image exists.
    # The attached run uses the same decision for --prefix=view.
    unused = top / "not-created"
    run("groupadd", "-P", "view", "extra", code=3, root=unused)
    require(not unused.exists(), "relative selector created workspace")
    missing = {"chage": 15, "groupadd": 10, "groupdel": 6, "groupmod": 6, "useradd": 6,
               "userdel": 6, "usermod": 6}
    for tool, code in missing.items():
        run(tool, "-P", "/image", "inner", code=code)
    require(not image.exists(), "implicit prefix creation")
    image.symlink_to(top, target_is_directory=True)
    run("groupadd", "-P", "/image", "bad", code=1)
    image.unlink()
    image.mkdir(mode=0o700)
    run("groupadd", "-P", "/image", "bad", code=10)
    inner.symlink_to(outer, target_is_directory=True)
    run("groupadd", "--prefix", "/image", "bad", code=1)
    inner.unlink()
    inner.mkdir(mode=0o700)
    run("groupadd", "--prefix", "/image", "bad", code=1)
    run("acct-init", root=inner)
    run("groupadd", "-g", "2000", "base", root=inner)
    run("groupadd", "-g", "2002", "aux", root=inner)
    run("useradd", "-M", "-g", "base", "-u", "2001", "inner", root=inner)
    before = snapshot(inner)
    run("useradd", "-P", "/image", "-m", "bad", code=2)
    run("useradd", "-P", "/image", "-c", "private:field", "bad", code=3)
    run("usermod", "-P", "/image", "-e", "not-a-date", "inner", code=3)
    run("groupadd", "-P", "view", "extra", code=3)
    run("groupadd", "--prefix", "image", "extra", code=3)
    for p in (".", "..", "", str(top), "/image/..", "/image/", "/other", "/", "two/leaves",
              "path/", "./view", "../view", "bad name", "-R", "-P", "--prefix=/image",
              "a" * 256):
        run("groupadd", "-P", p, "bad", code=2)
    for args in (("view",), ("view", "-f", "extra"), ("view", "-P", "/image", "extra"),
                 ("view", "--prefix=/image", "extra"), ("view", "-R", "other", "extra"),
                 ("view", "extra", "again"), ("view", "--help"), ("view", "--"),
                 ("view", "bad:name"), ("view", ""), ("view", "123"), ("view", "root")):
        run("groupadd", "-P", *args, code=2)
    run("groupadd", "-R", "view", "extra", code=2)
    for tool in ("chage", "groupmod", "groupdel", "useradd", "usermod", "userdel", "faillock"):
        run(tool, "-P", "view", "extra", code=2)
    for args in (("-P",), ("-P", "/image"), ("-P", "/image", "-P", "/image", "bad"),
                 ("--prefix", "/image", "--prefix=/image", "bad"),
                 ("--prefix=/image", "--prefix", "/image", "bad"),
                 ("--prefix=/image", "--root=/image", "bad"),
                 ("--prefix=/image=", "bad"), ("-P/image", "bad"),
                 ("--prefix=/image", "--workspace", "x", "bad"),
                 ("-P", "/image", "-R", "/image", "bad"),
                 ("-R", "/image", "-P", "/image", "bad"),
                 ("--prefix", "/image", "--workspace", "x", "bad")):
        run("groupadd", *args, code=2)
    for tool in (["chpasswd", "faillock"] + ([] if core else ["pwck", "grpck", "gpasswd"])):
        run(tool, "-P", "/image", "bad", code=2)
    for directory in (inner, image):
        directory.chmod(0o750)
        run("groupadd", "-P", "/image", "bad", code=1)
        directory.chmod(0o700)
    require(before == snapshot(inner), "invalid prefix mutated inner workspace")
    require(outer_state == snapshot(outer), "outer modified before positive cases")
    run("groupadd", "-P", "/image", "-g", "2004", "team")
    run("groupmod", "--prefix", "/image", "-n", "orchard", "aux")
    run("groupdel", "-P", "/image", "orchard")
    run("useradd", "-P", "/image", "-N", "-g", "base", "-M", "-u", "2004", "extra")
    # A later token can be the complete value of an unrelated option.
    run("usermod", "--prefix", "/image", "-c", "--prefix=/image", "inner")
    require(":--prefix=/image:" in (inner / "passwd").read_text(), "comment became a selector")
    run("usermod", "--prefix", "/image", "-c", "inside", "inner")
    run("chage", "-P", "/image", "-m", "3", "inner")
    fields = [line.split(":") for line in (inner / "shadow").read_text().splitlines()]
    require([v[3] for v in fields if v[0] == "inner"] == ["3"], "inner chage field")
    require(":inside:" in (inner / "passwd").read_text(), "inner comment")
    run("userdel", "-P", "/image", "inner")
    passwd = (inner / "passwd").read_text()
    group = (inner / "group").read_text()
    require("extra:x:2004:2000:" in passwd and "inner:" not in passwd, "inner accounts")
    require("team:x:2004:" in group and "aux:" not in group and "orchard:" not in group,
            "inner groups")
    require((inner / "gshadow").exists() == gshadow, "inner gshadow profile")
    (inner / "default").mkdir(mode=0o700)
    run("useradd", "--prefix", "/image", "-D", "-b", "/custom")
    require(b"HOME=/custom\n" in run("useradd", "-P", "/image", "-D"), "inner default")
    require(not (outer / "default").exists(), "prefix wrote outer defaults")
    run("acct-fsck", root=inner)
    require(snapshot(outer) == outer_state, "outer state or inode changed")
    print(f"prefix 7 commands, {count} process checks, attached={attached}, "
          f"core={core}, gshadow={gshadow}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--core", action="store_true")
    parser.add_argument("--gshadow", action="store_true")
    opts = parser.parse_args()
    for joined in (False, True):
        with tempfile.TemporaryDirectory(dir=os.getcwd(), prefix="acct-prefix-") as work:
            exercise(opts.bin.resolve(), Path(work), opts.core, opts.gshadow, joined)
