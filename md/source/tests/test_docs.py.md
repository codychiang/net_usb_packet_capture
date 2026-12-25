# `tests/test_docs.py`

- SHA-256: `ddc837e4f813dc02da274e0d15fd91f9e2b45452d75688bc88cf383863b3e4b0`
- EOL: `lf`

````python
"""The md folder must stay complete enough to rebuild the program."""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import md_snapshot  # noqa: E402


@unittest.skipUnless((ROOT / "md").exists(), "md folder not present")
class TestDocs(unittest.TestCase):
    def test_snapshot_is_current(self):
        _, bad, orphans = md_snapshot.stale()
        self.assertEqual(([str(p) for p in bad], [str(p) for p in orphans]), ([], []), "run: python tools/md_snapshot.py export")

    def test_readme_program_restores_everything(self):
        code = re.search(r"```python\n(.*?)```", (ROOT / "md" / "README.md").read_text(encoding="utf-8"), re.S)[1]
        with tempfile.TemporaryDirectory() as d:
            shutil.copytree(ROOT / "md", Path(d, "md"))
            Path(d, "restore.py").write_text(code, encoding="utf-8")
            cmd = [sys.executable, os.path.join(d, "restore.py"), os.path.join(d, "out")]
            env = {**os.environ, "PYTHONUTF8": "1"}
            subprocess.run(cmd, check=True, capture_output=True, env=env)
            for p in md_snapshot.sources():
                got = Path(d, "out", p.relative_to(ROOT)).read_bytes()
                self.assertEqual(got.replace(b"\r\n", b"\n"), p.read_bytes().replace(b"\r\n", b"\n"), p)
                self.assertEqual(b"\r\n" in got, p.suffix == ".bat", p)
            self.assertNotEqual(subprocess.run(cmd, capture_output=True, env=env).returncode, 0, "must refuse a non-empty target")

    def test_api_document_lists_every_route(self):
        doc = (ROOT / "md" / "06_API規格.md").read_text(encoding="utf-8")
        for path in re.findall(r'@r\.(?:get|post)\("([^"]+)"', (ROOT / "app" / "server.py").read_text(encoding="utf-8")):
            short = re.sub(r"\{key\}.*", "", path)
            self.assertTrue(short in doc or "/" + path.rsplit("/", 1)[1] in doc, path)

    def test_links_resolve(self):
        for p in (ROOT / "md").glob("*.md"):
            for link in re.findall(r"\]\((?!https?:)([^)#]+)\)", p.read_text(encoding="utf-8")):
                self.assertTrue((p.parent / link).exists(), f"{p.name}: {link}")


if __name__ == "__main__":
    unittest.main()

````
