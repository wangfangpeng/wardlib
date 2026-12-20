"""Use real pkg-config and both private adapters in a temporary HOST prefix."""
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
BUILD = Path(sys.argv[1]).resolve()
ADAPTERS = BUILD / "src/wardlib/compat"
CLIENT = ROOT / "tests/dev08/oracle/abi.c"
PKG = shutil.which("pkg-config") or shutil.which("pkgconf")
if not PKG:
    raise SystemExit("pkg-config or pkgconf required")


def run(cmd, **kwargs):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=45, check=True,
                          **kwargs).stdout.strip()


def probe(prefix, shared):
    include = prefix / "include"
    lib = prefix / "lib"
    db = lib / "pkgconfig"
    db.mkdir(parents=True)
    include.mkdir()
    for api, name, header in (("quality", "pwquality", "pwquality.h"),
                              ("crack", "crack", "crack.h")):
        shutil.copyfile(ADAPTERS / "headers" / api / header, include / header)
        kind = "SHARED" if shared else "STATIC"
        ext = (".dylib" if sys.platform == "darwin" else ".so") if shared else ".a"
        path = ADAPTERS / f"libdev08_{api}_{kind}{ext}"
        (lib / f"lib{name}{ext}").symlink_to(path.resolve(strict=True))
    if not shared:
        # Combine actual private archives for this probe only.
        members = []
        for folder, target in (("wardlib", "dev03_engine"), ("common", "dev02_common"),
                               ("common", "dev01_common")):
            work = prefix / target
            work.mkdir()
            run(["ar", "-x", BUILD / "src" / folder / f"lib{target}.a"], cwd=work)
            objects = sorted(work.glob("*.o"))
            if not objects:
                raise RuntimeError("empty HOST archive")
            members.extend(objects)
        run(["ar", "rcs", lib / "libward.a", *members])
    env = {k: v for k, v in os.environ.items() if not k.startswith("PKG_CONFIG")}
    env.update(PKG_CONFIG_LIBDIR=str(db), LC_ALL="C")
    for module in ("libward", "pwquality"):
        text = (ROOT / f"cmake/pkgconfig/{module}.pc.in").read_text()
        text = text.replace("@WARD_PC_PREFIX@", str(prefix)).replace("@WARD_PC_LIBDIR@", "lib")
        (db / f"{module}.pc").write_text(text.replace("@WARD_PC_VERSION@", "0.0.0"))
        if run([PKG, "--variable=prefix", module], env=env) != str(prefix):
            raise RuntimeError("package resolved outside isolated prefix")
    flags = shlex.split(run([PKG, *([] if shared else ["--static"]), "--cflags", "--libs",
                             "pwquality"], env=env))
    expected = {f"-I{include}", f"-L{lib}", "-lpwquality"}
    if shared and "-lward" in flags:
        raise RuntimeError("private dependency exposed")
    if not shared:
        expected.update(("-lward", "-pthread"))
    if not expected.issubset(flags):
        raise RuntimeError("unexpected pkg-config flags")
    # GNU ld scans archives in order. Both adapters depend on libward.
    flags.insert(flags.index("-lpwquality"), "-lcrack")
    exe = prefix / "client"
    run([os.environ.get("CC", "cc"), "-std=c99", "-Werror", CLIENT, *flags,
         "-Wl,-rpath," + str(ADAPTERS), "-o", exe], env=env)
    return run([exe], env=env)


with tempfile.TemporaryDirectory(dir=BUILD / "tests/dev09") as tmp:
    static = probe(Path(tmp) / "static", False)
    dynamic = probe(Path(tmp) / "shared", True)
    if static != dynamic or len(static.splitlines()) != 53:
        raise RuntimeError("unexpected public constants")
print("HOST pkg-config: private static and shared clients passed")
