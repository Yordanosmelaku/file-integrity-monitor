import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import fim

SCRIPT = str(Path(__file__).with_name("fim.py"))


class Tests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name, "data")
        self.root.mkdir()
        self.base = Path(t.name, "baseline.json")
        for name in ("a.txt", "b.txt", "c.txt", "noise.log"):
            (self.root / name).write_text(name)

    def run_fim(self, *args, key="k"):
        return subprocess.run([sys.executable, SCRIPT, *map(str, args)], capture_output=True, text=True,
                              env={**os.environ, "FIM_KEY": key})

    def test_full_cycle(self):
        self.run_fim("baseline", self.root, "--output", self.base, "--exclude", "*.log")
        self.assertEqual(self.run_fim("check", self.base).returncode, 0)
        (self.root / "a.txt").write_text("changed")
        (self.root / "b.txt").unlink()
        (self.root / "new.txt").write_text("x")
        (self.root / "noise.log").write_text("ignored")
        os.chmod(self.root / "c.txt", 0o600)
        r = self.run_fim("check", self.base)
        self.assertEqual(r.returncode, 1)
        for word in ("[MODIFIED]", "[DELETED]", "[ADDED]", "-> 0o600", "4 change(s)"):
            self.assertIn(word, r.stdout)

    def test_tampered_baseline(self):
        self.run_fim("baseline", self.root, "--output", self.base)
        data = json.loads(self.base.read_text())
        data["data"]["files"].popitem()
        self.base.write_text(json.dumps(data))
        self.assertEqual(self.run_fim("check", self.base).returncode, 2)

    def test_wrong_key(self):
        self.run_fim("baseline", self.root, "--output", self.base)
        self.assertEqual(self.run_fim("check", self.base, key="other").returncode, 2)

    def test_no_change(self):
        files, _ = fim.snapshot([self.root])
        self.assertEqual(fim.compare(files, files), [])


if __name__ == "__main__":
    unittest.main()
