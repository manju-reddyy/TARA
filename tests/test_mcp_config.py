"""Tests for tools/check_mcp_config.py: finding MCP servers that bypass the TARA gateway.
Run: python tests/test_mcp_config.py
"""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "tools"))

import check_mcp_config as chk  # noqa: E402

WRAPPED = {"command": "python", "args": ["C:/Users/me/tara/tara/mcp_gateway.py", "--name", "files", "--",
                                         "npx", "-y", "@modelcontextprotocol/server-filesystem", "/data"]}
DIRECT = {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/data"]}


class McpConfigTest(unittest.TestCase):
    def write(self, doc):
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(doc, f)
        self.addCleanup(os.remove, path)
        return path

    def statuses(self, doc):
        return {f["server"]: f["status"] for f in chk.check([self.write(doc)])}

    def test_wrapped_server_passes(self):
        self.assertEqual(self.statuses({"mcpServers": {"files": WRAPPED}})["files"], "wrapped")

    def test_direct_server_is_flagged(self):
        self.assertIn("directly", self.statuses({"mcpServers": {"files": DIRECT}})["files"])

    def test_windows_backslash_gateway_path_is_recognized(self):
        spec = {"command": "python", "args": ["C:\\Users\\me\\tara\\tara\\mcp_gateway.py", "--name", "x", "--", "srv"]}
        self.assertEqual(self.statuses({"mcpServers": {"x": spec}})["x"], "wrapped")

    def test_lookalike_filename_is_not_trusted(self):
        spec = {"command": "python", "args": ["not_mcp_gateway.py.evil", "--", "srv"]}
        self.assertNotEqual(self.statuses({"mcpServers": {"x": spec}})["x"], "wrapped")

    def test_remote_server_is_flagged(self):
        st = self.statuses({"mcpServers": {"remote": {"type": "http", "url": "https://mcp.example.com"}}})
        self.assertIn("remote", st["remote"])

    def test_claude_code_project_servers_are_scanned(self):
        doc = {"projects": {"C:/work/app": {"mcpServers": {"db": DIRECT, "files": WRAPPED}}}}
        st = self.statuses(doc)
        self.assertIn("directly", st["db"])
        self.assertEqual(st["files"], "wrapped")

    def test_strict_mode_fails_on_bypass(self):
        path = self.write({"mcpServers": {"a": WRAPPED, "b": DIRECT}})
        with redirect_stdout(io.StringIO()):
            self.assertEqual(chk.main([path, "--strict"]), 1)
            self.assertEqual(chk.main([path]), 0)

    def test_strict_mode_passes_when_all_wrapped(self):
        path = self.write({"mcpServers": {"a": WRAPPED}})
        with redirect_stdout(io.StringIO()):
            self.assertEqual(chk.main([path, "--strict"]), 0)

    def test_unreadable_config_is_reported(self):
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w") as f:
            f.write("{not json")
        self.addCleanup(os.remove, path)
        self.assertIn("unreadable", chk.check([path])[0]["status"])

    def test_missing_files_are_skipped(self):
        self.assertEqual(chk.check([os.path.join(tempfile.gettempdir(), "does-not-exist-123.json")]), [])


if __name__ == "__main__":
    unittest.main()
