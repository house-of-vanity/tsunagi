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
    platform = {"win32": "windows", "darwin": "macos", "linux": "linux"}[sys.platform]
    command = ["uv", "pip", "install", "--python", python, "--target", root / "packages"]
    env = os.environ.copy()
    if platform == "linux":
        command.extend(["--torch-backend", "cpu"])
    if platform == "macos":
        env["MACOSX_DEPLOYMENT_TARGET"] = "14.0"
        command.extend(["--python-platform", "aarch64-apple-darwin"])
    subprocess.run([*command, "-r", HERE / f"{platform}.lock"], check=True, env=env)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    build(parser.parse_args().output)
