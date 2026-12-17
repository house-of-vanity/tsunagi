import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import progress


class ProgressTest(unittest.TestCase):
    def test_partial_download_and_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            progress_file = Path(directory) / "models-progress.json"

            def download(*args, tqdm_class, **kwargs):
                with tqdm_class(desc="Reconstructing", unit="B", total=8000) as bar:
                    bar.update(2000)
                    status = json.loads(progress_file.read_text())
                    self.assertEqual(status["model"], "test-model")
                    self.assertEqual(status["percent"], 25)
                    self.assertGreater(status["bytes_per_second"], 0)
                    raise TimeoutError()

            with patch.dict(os.environ, RENSHI_PROGRESS=str(progress_file)), patch.object(progress, "_download", download):
                with self.assertRaises(TimeoutError):
                    progress.snapshot_download("immich-app/test-model")
                self.assertFalse(progress_file.exists())


if __name__ == "__main__":
    unittest.main()
