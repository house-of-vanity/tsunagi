import json
import os
import threading
import time
from pathlib import Path

from huggingface_hub import snapshot_download as _download
from tqdm import tqdm


_lock = threading.Lock()


def snapshot_download(repo_id, **kwargs):
    output = Path(os.environ["RENSHI_PROGRESS"])
    partial = output.with_suffix(".tmp")
    model = repo_id.split("/")[-1][:64]

    class ModelProgress(tqdm):
        def __init__(self, *args, **options):
            self.report = options.get("unit") == "B" and options.get("desc", "").startswith("Reconstruct")
            self.last_write = 0
            self.started = time.monotonic()
            super().__init__(*args, **options)

        def update(self, n=1):
            result = super().update(n)
            now = time.monotonic()
            if self.report and self.total and now - self.last_write > 0.3:
                status = {
                    "model": model,
                    "percent": min(100, max(0, int(self.n / self.total * 100))),
                    "bytes_per_second": int(self.n / max(0.001, now - self.started)),
                }
                try:
                    partial.write_text(json.dumps(status), encoding="utf-8")
                    partial.replace(output)
                    self.last_write = now
                except OSError:
                    pass
            return result

    with _lock:
        try:
            return _download(repo_id, tqdm_class=ModelProgress, **kwargs)
        finally:
            for file in (output, partial):
                try:
                    file.unlink(missing_ok=True)
                except OSError:
                    pass
