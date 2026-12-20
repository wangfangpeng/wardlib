"""Run two already built score probes. Only synthetic data and numeric outcomes."""
import os
import random
import subprocess
import sys
from pathlib import Path


def run(program, data):
    child = subprocess.run(
        [str(Path(program).resolve(strict=True))],
        input=data,
        capture_output=True,
        timeout=60,
        env=dict(os.environ, LC_ALL="C"),
        check=True,
    )
    results = [int(v) for v in child.stdout.split()]
    if len(results) != 21000:
        raise SystemExit("incomplete score probe")
    return results


def main(reference, preview):
    # Deterministic fixture generator. Never used for actual credentials.
    rng = random.Random(1405)
    groups = ("abcdefghijklmnopqrstuvABCXYZ0123#%*", "abXYZ7", "aabc01234567",
              "xX1!中甲乙汉ñÉ🙂", "甲乙丙丁戊")
    values = ["".join(rng.choices(group, k=rng.randrange(6, 24)))
              for group in groups for _ in range(600)]
    data = ("\n".join(values) + "\n").encode("utf-8")
    expected, actual = run(reference, data), run(preview, data)
    errors = [i for i, pair in enumerate(zip(expected, actual)) if pair[0] != pair[1]]
    print("checks", len(expected), "accepted", sum(v >= 0 for v in expected),
          "mismatches", len(errors))
    if errors:
        print("first sample number", 1 + errors[0] // 7, "minlen", 6 + errors[0] % 7)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(*sys.argv[1:]))
