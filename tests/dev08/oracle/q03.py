"""Compare two public Q03 probes. Any difference, including a trust refusal, exits 1."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def cases():
    ordered = {"20.conf": 13, "10.conf": 11}
    yield "main-only", dict(main=17, fragments=None)
    yield "empty-directory", dict(main=17)
    yield "main-override", dict(main=17, fragments=ordered)
    yield "fragments", dict(fragments=ordered)
    yield "missing-main", dict(main=None, fragments=ordered)
    yield "invalid-main", dict(main="minlen=19\n=oops\n", fragments=ordered)
    yield "invalid-fragment", dict(main=17, fragments={"10.conf": 11, "20.conf": "=oops\n"})
    yield "partial-fragment", dict(main=17, fragments={"10.conf": "minlen=11\n=oops\n",
                                                       "20.conf": 13})
    for name in (".conf", ".a.conf", ".CONF", "a.CONF", "a.conf.bak", "a.conf.conf",
                 "a.config.conf", "a.conflict.conf", "a.CONF.conf", ".conf.conf",
                 ".conf.bak.conf", "x.conf+y.conf", "a .conf", "a.b.conf"):
        yield "name-" + name, dict(fragments={name: 11})
    for name in ("-.conf", ".a.conf", "0.conf"):
        yield "order-" + name, dict(fragments={name: 11, ".conf": 13})
    yield "order-numeric", dict(fragments={"2.conf": 13, "10.conf": 11})
    for text in ("=bad", "=oops\n", "  =x\n", " = \n", "=\n", "==\n", "minlen==7\n",
                 "minlen= \n", "minlen\n", " minlen =9\0\n"):
        yield "syntax-" + repr(text), dict(main=text, fragments={"10.conf": 11})
    yield "directory-as-fragment", dict(fragments={"10.conf": 11, "d.conf": None})
    yield "file-as-directory", dict(main=17, fragments=None, wrong_kind=True)
    for node in ("dir", "dir/main", "dir/main.d", "dir/main.d/20.conf"):
        yield "symlink-" + node, dict(fragments=ordered, link=node)
        yield "writable-" + node, dict(fragments=ordered, writable=node)
    for name in (".conf", "a.conf.conf"):
        yield "symlink-" + name, dict(fragments={name: 11}, link="dir/main.d/" + name)
    for path in ("./dir/main", "dir/./main", "dir//main", "dir/../dir/main", "dir/main/"):
        yield "path-" + path, dict(path=path, fragments=ordered)
    for length in (253, 254, 255):
        yield "length-" + str(length), dict(main=17, fragments=None, leaf="m" * length)


def write(path, value):
    if isinstance(value, int):
        value = "minlen=%d\n" % value
    path.write_bytes(value.encode("ascii"))


def fixture(root, *, leaf="main", main="#\n", fragments=(), wrong_kind=False,
            link=None, writable=None, path=None):
    directory = root / "dir"
    directory.mkdir()
    if main is not None:
        write(directory / leaf, main)
    sub = directory / (leaf + ".d")
    if fragments is not None:
        sub.mkdir()
        for name, value in dict(fragments).items():
            if value is None:
                (sub / name).mkdir()
            else:
                write(sub / name, value)
    if wrong_kind:
        write(sub, "#\n")
    if link:
        entry = root / link
        entry.rename(entry.with_name("target"))
        entry.symlink_to("target")
    if writable:
        entry = root / writable
        entry.chmod(0o777 if entry.is_dir() else 0o666)
    return path or "dir/" + leaf


def compare(reference, candidate):
    programs = [str(Path(p).resolve(strict=True)) for p in (reference, candidate)]
    os.umask(0o077)
    count = differences = 0
    for label, options in cases():
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            path = fixture(Path(tmp), **options)
            results = [subprocess.check_output([p, path], cwd=tmp, timeout=10,
                                               env=dict(os.environ, LC_ALL="C"))
                       for p in programs]
            count += 1
            if results[0] != results[1]:
                differences += 1
                print(label, *(r.decode("ascii").rstrip("\n") for r in results), sep="\t")
    print("total", count, "equal", count - differences, "different", differences)
    return int(bool(differences))


if __name__ == "__main__":
    raise SystemExit(compare(*sys.argv[1:]))
