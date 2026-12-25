# `tools/packager.py`

- SHA-256: `5b0199a8464c8ad59a271f8785308c13a9caec71a46cb358bd3bacde4a927ede`
- EOL: `lf`

````python
"""Packaging window (tkinter): builds a standalone Windows program with PyInstaller.

pack.bat            open the window
pack.bat --build    build from the command line with default options (used for automated checks)
"""
import argparse
import os
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import run  # noqa: E402

NOWIN = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
VERSION_FILE = '''VSVersionInfo(ffi=FixedFileInfo(filevers=({v}), prodvers=({v})), kids=[StringFileInfo([StringTable('040404B0', [
StringStruct('CompanyName', {company!r}), StringStruct('FileDescription', 'Network & USB protocol analyzer'), StringStruct('FileVersion', {ver!r}),
StringStruct('ProductName', {name!r}), StringStruct('ProductVersion', {ver!r}), StringStruct('OriginalFilename', {exe!r})])]),
VarFileInfo([VarStruct('Translation', [1028, 1200])])])
'''


def app_version():
    with open(os.path.join(ROOT, "app", "__init__.py"), encoding="utf-8") as f:
        return re.search(r'__version__ = "([^"]+)"', f.read())[1]


class Builder:
    def __init__(self, opt, log, progress):
        self.o, self.log, self.progress, self.proc, self.cancelled = opt, log, progress, None, False

    def call(self, args, cwd=ROOT):
        if self.cancelled:
            raise RuntimeError("已取消")
        self.proc = subprocess.Popen(args, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
                                     creationflags=NOWIN, env={**os.environ, "PYTHONUTF8": "1"})
        for line in self.proc.stdout:
            self.log(line.rstrip())
        if self.proc.wait():
            raise RuntimeError("已取消" if self.cancelled else f"指令失敗（結束代碼 {self.proc.returncode}），詳見記錄")

    def cancel(self):
        self.cancelled = True
        if self.proc and self.proc.poll() is None:
            self.proc.kill()

    def build(self):
        o, t = self.o, time.time()
        name, ver = o["name"], o["version"]
        if not re.fullmatch(r"[A-Za-z0-9][\w .\-]{0,60}", name) or name.endswith((" ", ".")):
            raise RuntimeError("程式名稱只能使用英數字、空白、底線、連字號與句點")
        if not re.fullmatch(r"\d+(\.\d+){1,3}", ver):
            raise RuntimeError("版本格式應為 1.0.0")
        if name.lower() in ("captures", "data"):
            raise RuntimeError("此名稱為保留名稱")
        out = os.path.abspath(o["out"])
        self.progress(5, "準備建置環境")
        self.log("檢查 .venv 與建置套件（首次需下載 PyInstaller）…")
        self.call([sys.executable, "-c", f"import sys; sys.path.insert(0, {ROOT!r}); import run; run.ensure(); run.ensure('requirements-build.txt')"])
        work = os.path.join(ROOT, "build")
        os.makedirs(work, exist_ok=True)
        self.progress(25, "產生圖示與版本資訊")
        icon = o["icon"] or os.path.join(work, "app.ico")
        if not o["icon"]:
            self.call([run.PY, os.path.join(ROOT, "tools", "make_icon.py"), icon])
        vf = os.path.join(work, "version.txt")
        with open(vf, "w", encoding="utf-8") as f:
            f.write(VERSION_FILE.format(v=", ".join((ver.split(".") + ["0"] * 4)[:4]), ver=ver, name=name, company=o["company"], exe=name + ".exe"))
        self.progress(35, "PyInstaller 打包中")
        args = [run.PY, "-m", "PyInstaller", "--noconfirm", "--clean", "--name", name, "--onefile" if o["onefile"] else "--onedir", "--icon", icon, "--version-file", vf,
                "--add-data", f"{os.path.join(ROOT, 'web')}{os.pathsep}web", "--distpath", out, "--workpath", os.path.join(work, "work"), "--specpath", work, "--paths", ROOT,
                "--exclude-module", "tkinter", "--exclude-module", "PIL", "--copy-metadata", "aiohttp", "--copy-metadata", "psutil", "--copy-metadata", "cryptography", "--console"]
        if o["admin"]:
            args.append("--uac-admin")
        self.call(args + [os.path.join(ROOT, "run.py")])
        target = os.path.join(out, name + ".exe") if o["onefile"] else os.path.join(out, name)
        exe = target if o["onefile"] else os.path.join(target, name + ".exe")
        if not os.path.exists(exe):
            raise RuntimeError("找不到輸出檔案")
        res = exe
        if o["zip"]:
            self.progress(90, "壓縮中")
            res = os.path.join(out, f"{name}-{ver}-win64.zip")
            with zipfile.ZipFile(res, "w", zipfile.ZIP_DEFLATED) as z:
                if o["onefile"]:
                    z.write(exe, os.path.basename(exe))
                else:
                    for d, _, fs in os.walk(target):
                        rel = os.path.relpath(d, target)
                        if rel.split(os.sep)[0] in ("captures", "data"):     # never ship the packager's own captures/settings
                            continue
                        for f in fs:
                            z.write(os.path.join(d, f), os.path.join(name, rel, f))
        if o["clean"]:
            shutil.rmtree(os.path.join(work, "work"), ignore_errors=True)
        self.progress(100, "完成")
        self.log(f"\n完成，耗時 {time.time() - t:.0f} 秒\n{exe}" + (f"\n{res}" if res != exe else ""))
        return res


DEFAULTS = {"name": "Tapline", "company": "", "icon": "", "out": os.path.join(ROOT, "dist"), "onefile": False, "admin": True, "zip": True, "clean": True}


def gui():
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    if os.name == "nt":
        import ctypes
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except OSError:
            pass
    w = tk.Tk()
    w.title("Tapline 打包工具")
    w.minsize(720, 620)
    w.configure(bg="#eef1f3")
    base = ("Microsoft JhengHei UI", 10)
    st = ttk.Style(w)
    st.theme_use("vista" if "vista" in st.theme_names() else "clam")
    st.configure(".", font=base)
    st.configure("TFrame", background="#eef1f3")
    st.configure("TLabel", background="#eef1f3")
    st.configure("TCheckbutton", background="#eef1f3")
    st.configure("TRadiobutton", background="#eef1f3")
    top = tk.Frame(w, bg="#14323f")
    top.pack(fill="x")
    tk.Label(top, text="Tapline 打包工具", bg="#14323f", fg="white", font=(base[0], 15, "bold")).pack(anchor="w", padx=20, pady=(14, 0))
    tk.Label(top, text="產生不需安裝 Python 即可執行的 Windows 程式", bg="#14323f", fg="#97b3c0", font=base).pack(anchor="w", padx=20, pady=(0, 14))
    f = ttk.Frame(w, padding=(20, 14))
    f.pack(fill="both", expand=True)
    f.columnconfigure(1, weight=1)
    f.rowconfigure(8, weight=1)
    V = {k: (tk.BooleanVar if isinstance(v, bool) else tk.StringVar)(value=v) for k, v in {**DEFAULTS, "version": app_version()}.items()}

    def entry(r, label, key, browse=None):
        ttk.Label(f, text=label).grid(row=r, column=0, sticky="w", pady=4, padx=(0, 14))
        ttk.Entry(f, textvariable=V[key]).grid(row=r, column=1, sticky="ew", pady=4)
        if browse:
            ttk.Button(f, text="瀏覽…", command=lambda: (p := browse()) and V[key].set(p)).grid(row=r, column=2, padx=(8, 0))
    entry(0, "程式名稱", "name")
    entry(1, "版本", "version")
    entry(2, "公司 / 作者", "company")
    entry(3, "自訂圖示 (.ico)", "icon", lambda: filedialog.askopenfilename(filetypes=[("圖示", "*.ico")]))
    entry(4, "輸出資料夾", "out", filedialog.askdirectory)
    ttk.Label(f, text="輸出形式").grid(row=5, column=0, sticky="w", pady=4)
    m = ttk.Frame(f)
    m.grid(row=5, column=1, sticky="w")
    ttk.Radiobutton(m, text="資料夾（啟動較快，建議）", variable=V["onefile"], value=False).pack(side="left", padx=(0, 16))
    ttk.Radiobutton(m, text="單一 EXE 檔", variable=V["onefile"], value=True).pack(side="left")
    c = ttk.Frame(f)
    c.grid(row=6, column=1, sticky="w", pady=(2, 8))
    for t, k in (("以系統管理員執行", "admin"), ("產生 ZIP", "zip"), ("清除暫存檔", "clean")):
        ttk.Checkbutton(c, text=t, variable=V[k]).pack(side="left", padx=(0, 16))
    bar = ttk.Progressbar(f, maximum=100)
    bar.grid(row=7, column=0, columnspan=3, sticky="ew", pady=(4, 8))
    lf = ttk.Frame(f)
    lf.grid(row=8, column=0, columnspan=3, sticky="nsew")
    log = tk.Text(lf, bg="#10191d", fg="#d5e0e5", font=("Consolas", 9), relief="flat", wrap="word", state="disabled", padx=10, pady=8, height=10)
    sb = ttk.Scrollbar(lf, command=log.yview)
    log.configure(yscrollcommand=sb.set)
    sb.pack(side="right", fill="y")
    log.pack(side="left", fill="both", expand=True)
    b = ttk.Frame(f)
    b.grid(row=9, column=0, columnspan=3, sticky="ew", pady=(12, 0))
    status = ttk.Label(b, text="就緒")
    status.pack(side="left")
    q, cur = queue.Queue(), {"b": None}

    def start():
        if cur["b"]:
            cur["b"].cancel()
            return
        opt = {k: v.get().strip() if isinstance(v.get(), str) else v.get() for k, v in V.items()}
        log.configure(state="normal")
        log.delete("1.0", "end")
        log.configure(state="disabled")
        bd = cur["b"] = Builder(opt, lambda s: q.put(("log", s)), lambda p, s: q.put(("prog", p, s)))
        go.configure(text="取消")

        def work():
            try:
                q.put(("done", bd.build()))
            except Exception as e:
                q.put(("fail", str(e)))
        threading.Thread(target=work, daemon=True).start()

    def pump():
        while not q.empty():
            x = q.get()
            if x[0] == "log":
                log.configure(state="normal")
                log.insert("end", x[1] + "\n")
                log.see("end")
                log.configure(state="disabled")
            elif x[0] == "prog":
                bar["value"] = x[1]
                status.configure(text=x[2])
            else:
                cur["b"] = None
                go.configure(text="開始打包")
                if x[0] == "done":
                    messagebox.showinfo("打包完成", x[1])
                else:
                    bar["value"] = 0
                    status.configure(text="失敗")
                    messagebox.showerror("打包失敗", x[1])
        w.after(100, pump)

    def opendir():
        os.makedirs(V["out"].get(), exist_ok=True)
        os.startfile(V["out"].get())
    go = ttk.Button(b, text="開始打包", command=start)
    go.pack(side="right")
    ttk.Button(b, text="開啟輸出資料夾", command=opendir).pack(side="right", padx=8)

    def closing():
        if cur["b"]:
            if not messagebox.askyesno("打包進行中", "要取消並關閉嗎？"):
                return
            cur["b"].cancel()
        w.destroy()
    w.protocol("WM_DELETE_WINDOW", closing)
    pump()
    return w


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true", help="不開視窗，直接以預設選項打包")
    ap.add_argument("--onefile", action="store_true")
    ap.add_argument("--no-admin", action="store_true")
    ap.add_argument("--out", default=DEFAULTS["out"])
    a = ap.parse_args()
    if not a.build:
        gui().mainloop()
        return
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    opt = {**DEFAULTS, "version": app_version(), "onefile": a.onefile, "admin": not a.no_admin, "out": a.out}
    try:
        Builder(opt, lambda s: print(s, flush=True), lambda p, s: print(f"== {p}% {s}", flush=True)).build()
    except RuntimeError as e:
        sys.exit(str(e))


if __name__ == "__main__":
    main()

````
