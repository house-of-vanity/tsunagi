"""Build the portable runtime zip or append it to the unsigned tray executable.

The input Python is a python-build-standalone install. Build dependencies into
a separate directory for that exact interpreter before invoking this script.
"""
import argparse
import os
from pathlib import Path
import shutil
import struct
import zipfile

VERSION = "0.14.0"
MAGIC = b"TSNGWEB1"


def pack(runtime, packages, output):
    if not (runtime / "python.exe").is_file():
        raise ValueError("portable Python executable missing")
    if not (packages / f"open_webui-{VERSION}.dist-info" / "METADATA").is_file():
        raise ValueError(f"expected open-webui {VERSION}")
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED, compresslevel=2) as archive:
        for folder, prefix in [(runtime, "python"), (packages, "packages")]:
            for root, dirs, names in os.walk(folder):
                dirs[:] = sorted(d for d in dirs if d != "__pycache__")
                for name in sorted(names):
                    source = Path(root) / name
                    if source.is_file() and source.suffix != ".pyc":
                        archive.write(source, Path(prefix) / source.relative_to(folder))


def attach(tray, archive, output):
    if output.resolve() == tray.resolve():
        raise ValueError("choose a separate output executable")
    with output.open("wb") as target, tray.open("rb") as binary, archive.open("rb") as data:
        shutil.copyfileobj(binary, target)
        shutil.copyfileobj(data, target)
        target.write(struct.pack("<Q", archive.stat().st_size) + MAGIC)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    for command, args in [("pack", ("runtime", "packages", "output")), ("attach", ("tray", "archive", "output"))]:
        mode = modes.add_parser(command)
        for arg in args:
            mode.add_argument(arg, type=Path)
    opts = vars(parser.parse_args())
    {"pack": pack, "attach": attach}[opts.pop("mode")](**opts)
