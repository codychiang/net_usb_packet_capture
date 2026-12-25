# `run.py`

- SHA-256: `1be03431a524bbb35c42046c5b67a4a71f3d38ab8db0e11b0aeeb73a1a78ad71`
- EOL: `lf`

````python
"""Launcher (standard library only): prepares .venv, installs requirements, then starts the app inside it."""
import hashlib
import os
import subprocess
import sys
import venv

ROOT = os.path.dirname(os.path.abspath(__file__))
VENV = os.path.join(ROOT, ".venv")
PY = os.path.join(VENV, "Scripts", "python.exe") if os.name == "nt" else os.path.join(VENV, "bin", "python")


def ensure(req="requirements.txt"):
    """Create the venv if needed and install `req` when its content or the Python version changed."""
    path = os.path.join(ROOT, req)
    with open(path, "rb") as f:
        want = hashlib.sha256(f.read() + sys.version.encode()).hexdigest()
    stamp = os.path.join(VENV, f".{req}.stamp")
    if os.path.exists(PY) and os.path.exists(stamp) and open(stamp).read() == want:
        return
    if not os.path.exists(PY) or subprocess.run([PY, "-c", "import pip"], capture_output=True).returncode:
        print("[1/2] 建立虛擬環境 .venv …", flush=True)
        venv.create(VENV, with_pip=True, clear=os.path.exists(VENV))
    print(f"[2/2] 安裝相依套件（{req}）…", flush=True)
    if subprocess.run([PY, "-m", "pip", "install", "--disable-pip-version-check", "-q", "-r", path]).returncode:
        sys.exit("套件安裝失敗，請檢查網路連線後再試一次。")
    with open(stamp, "w") as f:
        f.write(want)


def main():
    if sys.version_info < (3, 11):
        sys.exit("需要 Python 3.11 或更新版本。")
    if not getattr(sys, "frozen", False) and os.path.normcase(os.path.abspath(sys.prefix)) != os.path.normcase(VENV):
        ensure()
        try:
            sys.exit(subprocess.run([PY, os.path.abspath(__file__), *sys.argv[1:]]).returncode)
        except KeyboardInterrupt:
            sys.exit(0)
    sys.path.insert(0, ROOT)
    from app.server import main as app_main
    app_main()


if __name__ == "__main__":
    main()

````
