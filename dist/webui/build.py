"""Stage one self-contained runtime using the release host's architecture."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PYTHON = "3.12.16"


def build(root):
    platforms = {"win32": "windows", "linux": "linux"}
    if sys.platform not in platforms:
        raise SystemExit("The Open WebUI component supports Windows and Linux.")
    platform = platforms[sys.platform]
    root = root.resolve()
    root.mkdir(parents=True, exist_ok=False)
    subprocess.run(["uv", "python", "install", PYTHON], check=True)
    python = subprocess.check_output(
        ["uv", "python", "find", "--managed-python", PYTHON], text=True
    ).strip()
    prefix = subprocess.check_output(
        [python, "-I", "-c", "import sys; print(sys.base_prefix)"], text=True
    ).strip()
    shutil.copytree(prefix, root / "python", symlinks=os.name != "nt",
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    command = ["uv", "pip", "install", "--python", python, "--target", root / "packages"]
    if platform == "linux":
        command.extend(["--torch-backend", "cpu"])
    subprocess.run([*command, "-r", HERE / f"{platform}.lock"], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    build(parser.parse_args().output)
