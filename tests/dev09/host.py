"""Build private HOST previews only. Keep independent build and test evidence."""
import itertools
import os
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
DARWIN = sys.platform == "darwin"
ON = {True: "ON", False: "OFF"}
APIS = {
    "crack": {"FascistCheck", "FascistCheckUser", "GetDefaultCracklibDict"},
    "quality": {
        "pwquality_default_settings", "pwquality_free_settings",
        "pwquality_read_config", "pwquality_set_option", "pwquality_set_int_value",
        "pwquality_get_int_value", "pwquality_check", "pwquality_generate",
        "pwquality_strerror",
    },
}


def validate_exports(library, expected):
    flags = ["-gU"] if DARWIN else ["-D", "--defined-only"]
    lines = subprocess.check_output(["nm", *flags, library], text=True).splitlines()
    symbols = {line.split()[-1] for line in lines if line.split()}
    if DARWIN:
        symbols = {item.removeprefix("_") for item in symbols}
    if symbols != expected:
        raise RuntimeError(f"unexpected exports in {library.name}: {sorted(symbols ^ expected)}")


def validate_files(directory, adapters, shared):
    files = set(directory.glob("libdev08_*"))
    suffix = (".dylib" if DARWIN else ".so") if shared else ".a"
    for name, enabled in adapters.items():
        target = directory / f"libdev08_{name}_{'SHARED' if shared else 'STATIC'}{suffix}"
        header = "pwquality.h" if name == "quality" else "crack.h"
        if (directory / "headers" / name / header).is_file() != enabled:
            raise RuntimeError(f"unexpected header selection for {name}")
        if enabled:
            if target not in files or not target.is_file():
                raise RuntimeError(f"missing adapter {target.name}")
            files.remove(target)
            if shared:
                validate_exports(target, APIS[name])
    if files:
        raise RuntimeError("disabled adapter or unexpected library kind present")


def validate_cli(directory, crack):
    cli = directory / "ward-check"
    sample = b"Z9pQ!rTw"
    # Check streams in memory. Do not emit them on failure.
    for args, data, status, output in [
        ([], sample + b"\n", 0, b"1: OK\n"),
        ([], b"A\0B\n" + sample, 2, b"1: invalid input\n2: OK\n"),
        ([], b"m" * 8192 + b"\r\n" + sample, 2, b"1: invalid input\n2: OK\n"),
        (["--compat-cracklib"], sample, 0 if crack else 2, sample + b": OK\n" if crack else b""),
    ]:
        run = subprocess.run([cli, *args], input=data, capture_output=True, timeout=30)
        if run.returncode != status or run.stderr or run.stdout != output:
            raise RuntimeError(f"unexpected CLI status or captured stream in {directory}")


def main():
    if not (DARWIN or sys.platform == "linux"):
        raise SystemExit("requires a supported HOST")
    os.environ["LC_ALL"] = "C"
    parent = ROOT / "build"
    parent.mkdir(exist_ok=True)
    base = Path(tempfile.mkdtemp(dir=parent, prefix="dev09-"))
    print(f"HOST evidence in {base}", flush=True)
    for crack, quality, shared in itertools.product((True, False), repeat=3):
        name = f"crack-{ON[crack]}-quality-{ON[quality]}-shared-{ON[shared]}"
        build = base / name
        with (base / f"{name}.log").open("w", encoding="utf-8") as log:
            for command in [
                ["cmake", "-S", ROOT, "-B", build, "-DCMAKE_BUILD_TYPE=Release",
                 "-DWARD_BUILD_ROLE=HOST", "-DBUILD_TESTING=ON", "-DWARD_DEV08_PREVIEW=ON",
                 f"-DENABLE_CRACKLIB_COMPAT={ON[crack]}",
                 f"-DENABLE_PWQUALITY_COMPAT={ON[quality]}",
                 f"-DWARD_BUILD_STATIC={ON[not shared]}", f"-DWARD_BUILD_SHARED={ON[shared]}",
                 f"-DENABLE_PAM_DLOPEN={ON[shared]}"],
                ["cmake", "--build", build, "--parallel", "4"],
                ["ctest", "--test-dir", build, "--no-tests=error", "--output-on-failure",
                 "-R", r"^(dev0[89]\.|no_products$)"],
            ]:
                subprocess.run(command, check=True, stdout=log, stderr=subprocess.STDOUT)
        lib = build / "src" / "wardlib" / "compat"
        validate_files(lib, {"crack": crack, "quality": quality}, shared)
        validate_cli(lib, crack)
        print(f"pass {name}", flush=True)
    print("HOST only. Product gates and target acceptance remain open.")


if __name__ == "__main__":
    main()
