"""Keep each destructive synthetic fixture beneath the build directory."""
import os
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory(dir=os.getcwd()) as work:
    subprocess.run([os.path.abspath(sys.argv[1])], cwd=work, check=True)
