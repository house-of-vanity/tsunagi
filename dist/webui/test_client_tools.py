import asyncio
import json
import runpy
from pathlib import Path
import unittest

tools = runpy.run_path(str(Path(__file__).resolve().parents[2] /
                          "crates/tsunagi-tray/src/webui/client_tools.py"))


class ClientTools(unittest.TestCase):
    def test_native_probe_requires_a_real_structured_call(self):
        classify = tools["classify"]
        call = {"function": {"name": "tsunagi_probe", "arguments": '{"value":"ok"}'}}
        self.assertEqual(classify(200, {"choices": [{"message": {"tool_calls": [call]}}]}), "native")
        self.assertEqual(classify(200, {"choices": [{"message": {"content": "ok"}}]}), "legacy")
        self.assertEqual(classify(400, {"error": {"message": "tools not supported"}}), "legacy")
        self.assertIsNone(classify(503, {}))
        self.assertIsNone(classify(401, {}))

    def test_public_read_rejects_internal_and_credentialed_urls(self):
        for url in ["file:///etc/hosts", "http://127.0.0.1/", "http://[::1]/",
                    "https://user:password@example.org/", "http://169.254.169.254/"]:
            with self.subTest(url=url), self.assertRaises(ValueError):
                asyncio.run(tools["public_target"](url))


if __name__ == "__main__":
    unittest.main()
