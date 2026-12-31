"""E05 HOST rehearsal only. Collect fixed, non-sensitive timing records or verify a run."""
import argparse
import csv
import hashlib
import io
import itertools
import json
from pathlib import Path
import platform
import re
import subprocess
import tempfile

CASES = ("hit", "miss", "max", "utf8")
THREADS = (1, 2, 4, 8, 16)
ROUNDS = (1, 2, 3)
N = 1000
HEADER = ("role case threads round warmup samples load_ns first_ns elapsed_ns p50_ns p95_ns "
          "p99_ns max_ns calls_per_sec peak_rss_bytes errors").split()


def require(ok, why):
    if not ok:
        raise ValueError(why)


def digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def groups():
    for trial, case, count in itertools.product(ROUNDS, CASES, THREADS):
        yield f"{case}-{count}-{trial}.txt", case, count, trial


def summarize(path, case, count, trial):
    lines = path.read_text(encoding="ascii").splitlines()
    require(len(lines) == N + 1, f"{path.name}: sample count")
    load, first, elapsed, rss, errors = map(int, lines[0].split())
    values = sorted(map(int, lines[1:]))
    require(min(load, elapsed, rss) > 0 and min(first, values[0]) >= 0 and
            values[-1] <= elapsed and sum(values) <= count * elapsed and errors == 0,
            f"{path.name}: timing, RSS or correctness")
    # Nearest rank, never interpolate or pool different rounds.
    ranks = [values[(N * p + 99) // 100 - 1] for p in (50, 95, 99)]
    return ["HOST", case, count, trial, 100, N, load, first, elapsed, *ranks, values[-1],
            f"{N * 1_000_000_000 / elapsed:.2f}", rss, errors]


def report(folder):
    text = io.StringIO()
    out = csv.writer(text, lineterminator="\n")
    out.writerow(HEADER)
    for leaf, case, count, trial in groups():
        out.writerow(summarize(folder / leaf, case, count, trial))
    return text.getvalue().encode("ascii")


def verify(folder):
    manifest = json.loads((folder / "run.json").read_text(encoding="ascii"))
    require(manifest["role"] == "HOST" and manifest["dictionary_bytes"] == 4000000,
            "role or fixture size")
    for key in ("system", "arch"):
        require(isinstance(manifest.get(key), str) and manifest[key].strip(), "missing " + key)
    for key in ("executable_sha256", "dictionary_sha256"):
        require(isinstance(manifest.get(key), str) and
                re.fullmatch("[0-9a-f]{64}", manifest[key]), "invalid " + key)
    names = {name for name, *_ in groups()}
    require(set(manifest["raw"]) == names == {p.name for p in folder.glob("*.txt")},
            "run inventory")
    for leaf in names:
        require(digest(folder / leaf) == manifest["raw"][leaf], f"{leaf}: changed")
    require(report(folder) == (folder / "summary.csv").read_bytes(), "stale summary")
    print("HOST only: 4 cases x 5 thread counts x 3 rounds x 1000 calls, no unexpected results")


def collect(exe, folder):
    manifest = dict(role="HOST", system=platform.system(), arch=platform.machine(),
                    executable_sha256=digest(exe), raw={})
    folder.mkdir(exist_ok=False)
    # Use a distinct packing process. Its heap and high-water mark are not
    # included in any of the 60 measurement processes.
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        subprocess.run([exe, "--prepare"], cwd=tmp, check=True, timeout=60)
        fixture = Path(tmp) / "sample.wd"
        manifest.update(dictionary_sha256=digest(fixture), dictionary_bytes=fixture.stat().st_size)
        require(manifest["dictionary_bytes"] == 4000000, "packed image size")
        for leaf, case, count, trial in groups():
            path = folder / leaf
            with path.open("xb") as raw:
                subprocess.run([exe, case, str(count)], cwd=tmp, stdout=raw, check=True, timeout=60)
            summarize(path, case, count, trial)
            manifest["raw"][leaf] = digest(path)
        require(digest(fixture) == manifest["dictionary_sha256"] and
                digest(exe) == manifest["executable_sha256"], "sampling inputs changed")
    (folder / "run.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="ascii")
    (folder / "summary.csv").write_bytes(report(folder))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, help="new run directory, or an existing one to verify")
    parser.add_argument("--collect", type=Path, metavar="PROGRAM",
                        help="run the locally built dev06_host_sample")
    args = parser.parse_args()
    if args.collect:
        collect(args.collect.resolve(strict=True), args.folder)
    verify(args.folder)


if __name__ == "__main__":
    main()
