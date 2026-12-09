"""Unload the selected network's pre-managed WebUI after an explicit Stop."""
import os
import site
import sys

packages, directory, agent, network = sys.argv[1:]
if packages:
    site.addsitedir(packages)
import psutil


def canonical(path):
    return os.path.normcase(os.path.realpath(path))


def matches(worker, owner):
    args = worker.cmdline()
    parent_args = owner.cmdline()
    return (
        len(args) in (6, 7) and args[1] == "-I"
        and canonical(args[2]) == canonical(os.path.join(directory, "launch.py"))
        and canonical(args[4]) == canonical(directory)
        and parent_args[1:] == ["--webui-supervisor", agent, network]
        and os.path.basename(owner.exe()).lower() in ("tsunagi-tray", "tsunagi-tray.exe")
    )


servers = []
for worker in psutil.process_iter(["name"]):
    if not (worker.info["name"] or "").lower().startswith("python"):
        continue
    try:
        owner = worker.parent()
        if owner and matches(worker, owner):
            servers.append((worker, owner))
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        continue
if len(servers) != 1:
    sys.exit("Cannot identify a unique legacy WebUI for this network")
worker, owner = servers[0]
children = worker.children(recursive=True)
# psutil checks process identity before signalling. The supervisor exits when
# its Python child exits; other networks may be served by the same binary.
worker.terminate()
for child in children:
    try:
        child.terminate()
    except psutil.NoSuchProcess:
        pass
_, remaining = psutil.wait_procs([worker, *children], timeout=3)
for process in remaining:
    process.kill()
_, remaining = psutil.wait_procs([worker, owner, *children], timeout=6)
if remaining:
    sys.exit("Legacy WebUI shutdown did not finish")
