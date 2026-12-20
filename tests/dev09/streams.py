"""Run ward-check against synthetic byte streams, including real POSIX pipe errors."""
import os
import subprocess
import sys


def check(args, data, expected):
    result = subprocess.run([sys.argv[1], *args], input=data, capture_output=True, timeout=15)
    if (result.returncode, result.stdout, result.stderr) != (2, expected, b""):
        raise RuntimeError("unexpected stream or exit status")


def broken_consumer(args, data):
    reader, writer = os.pipe()
    os.close(reader)
    with os.fdopen(writer, "wb") as sink:
        result = subprocess.run([sys.argv[1], *args], input=data, stdout=sink,
                                stderr=subprocess.PIPE, timeout=15)
    if result.returncode != 2 or result.stderr:
        raise RuntimeError("closed output pipe did not produce a controlled I/O error")


sample = b"Z9pQ!rTw"
check([], b"\0", b"1: invalid input\n")
check([], b"A\0B\n" + sample, b"1: invalid input\n2: OK\n")
check([], b"x" * 8192 + b"\r\n" + sample, b"1: invalid input\n2: OK\n")
# A pipe writer cannot serve as an input stream. Never touch a device or a real account.
reader, writer = os.pipe()
os.close(reader)
with os.fdopen(writer, "wb") as source:
    result = subprocess.run([sys.argv[1]], stdin=source, capture_output=True, timeout=15)
if result.returncode != 2 or result.stdout or result.stderr:
    raise RuntimeError("read error misreported as EOF")
broken_consumer(["--help"], b"")
broken_consumer([], sample + b"\n")
broken_consumer([], b"\n" * 8192)
broken_consumer([], b"\0\n" * 8192)
if sys.argv[2] == "ON":
    broken_consumer(["--compat-cracklib"], b"A\n" * 8192)
