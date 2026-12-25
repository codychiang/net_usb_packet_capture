# `tools/md_snapshot.py`

- SHA-256: `b95fe8f08960a6de0c198d6f01717a734252ebaa5202acf925efa3379327cece`
- EOL: `lf`

````python
"""Keeps md/source in step with the code: one Markdown file per source file.

python tools/md_snapshot.py export | check

The restore program lives in md/README.md on purpose, so the md folder is self-contained.
"""
import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "md" / "source"
FILES = [".gitattributes", ".gitignore", "*.md", "*.bat", "*.txt", "*.py", "*.code-workspace", "captures/.gitkeep", "app/**/*.py", "tests/*.py", "tools/*.py",
         "web/*.*", "web/js/*.js"]
LANG = {".py": "python", ".js": "javascript", ".css": "css", ".html": "html", ".svg": "xml", ".bat": "bat", ".md": "markdown", ".code-workspace": "json"}


def sources():
    return sorted({p for g in FILES for p in ROOT.glob(g) if p.is_file()})


def render(p):
    """One newline is always added before the closing fence, so files without a final newline survive too.
    Hash and text are normalised to the line endings .gitattributes prescribes, so any checkout gives the same result."""
    text = p.read_bytes().decode("utf-8").replace("\r\n", "\n")
    rel, eol = p.relative_to(ROOT).as_posix(), "crlf" if p.suffix == ".bat" else "lf"
    digest = hashlib.sha256((text.replace("\n", "\r\n") if eol == "crlf" else text).encode()).hexdigest()
    fence = "`" * max(4, 1 + max((len(x) for x in re.findall("`+", text)), default=0))
    return OUT / (rel + ".md"), f"# `{rel}`\n\n- SHA-256: `{digest}`\n- EOL: `{eol}`\n\n{fence}{LANG.get(p.suffix, 'text')}\n{text}\n{fence}\n"


def stale():
    """Snapshot paths that are missing, outdated or orphaned."""
    want = dict(render(p) for p in sources())
    have = set(OUT.rglob("*.md")) if OUT.exists() else set()
    bad = [p for p, t in want.items() if p not in have or p.read_bytes().decode("utf-8").replace("\r\n", "\n") != t]
    return want, bad, have - set(want)


def main(cmd):
    want, bad, orphans = stale()
    if cmd == "export":
        for p in bad:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(want[p], encoding="utf-8", newline="\n")
        for p in orphans:
            p.unlink()
        print(f"共 {len(want)} 個檔案，更新 {len(bad)}，移除 {len(orphans)}")
    elif bad or orphans:
        sys.exit("快照過期，請執行 python tools/md_snapshot.py export：\n" + "\n".join(str(p.relative_to(ROOT)) for p in [*bad, *orphans]))
    else:
        print(f"{len(want)} 個檔案皆一致")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    if sys.argv[1:] not in (["export"], ["check"]):
        sys.exit(__doc__)
    main(sys.argv[1])

````
