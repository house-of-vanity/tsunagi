"""Private lifetime channel between the desktop tray and its Python worker."""
import os
import re
import signal
import threading


def watch_owner(on_stop):
    pipe = os.fdopen(os.dup(0), "rb", buffering=0)
    # Libraries and subprocesses must see ordinary closed input. Only this
    # launcher consumes the credential and the lifetime signal.
    with open(os.devnull, "rb", buffering=0) as empty_input:
        os.dup2(empty_input.fileno(), 0)
    credential = pipe.readline(66)
    if not re.fullmatch(rb"[0-9a-f]{64}\n", credential):
        raise RuntimeError("Missing Tsunagi startup credential")

    def watch():
        if pipe.read(1) == b"Q":
            on_stop()
            pipe.read(1)
        # EOF also arrives if the owner crashed. Unix workers and their
        # descendants share a dedicated process group. Windows owns a job.
        if os.name == "posix" and os.getpgrp() == os.getpid():
            os.killpg(os.getpid(), signal.SIGKILL)
        os._exit(0)

    threading.Thread(target=watch, daemon=True).start()
    return credential[:-1].decode("ascii")
