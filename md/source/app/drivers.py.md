# `app/drivers.py`

- SHA-256: `42c51358d1c52b9a225fb008371cb5edbcfbb702fc93d523ef996483b02a7cd9`
- EOL: `lf`

````python
"""Driver and Python package management.

Installers are fetched only from the vendors' own sites, must carry a valid Authenticode signature from the expected
publisher, and are launched through UAC so the user sees and confirms the official setup wizard.
"""
import ctypes
import json
import os
import re
import subprocess
import sys
import threading
import urllib.request
from importlib import metadata

from . import capture

WIN = sys.platform == "win32"
FROZEN = getattr(sys, "frozen", False)
UA = {"User-Agent": "Mozilla/5.0 (driver-manager)"}

DRIVERS = {
    "npcap": {"title": "Npcap", "role": "網路封包擷取", "service": "npcap", "site": "https://npcap.com/", "signer": ("Nmap Software LLC", "Insecure.Com LLC"),
              "desc": "擷取乙太網路、Wi-Fi 與 Loopback 的完整封包（含 IPv6、ARP），並支援 BPF 擷取過濾器。", "reboot": False,
              "license": "個人使用免費，免費版限安裝於 5 台系統；商業散布需另購 Npcap OEM 授權"},
    "usbpcap": {"title": "USBPcap", "role": "USB 封包擷取", "service": "USBPcap", "site": "https://desowin.org/usbpcap/", "signer": ("Tomasz Moń",),
                "desc": "以過濾驅動程式擷取 USB 根集線器上的所有傳輸（Control / Bulk / Interrupt / Isochronous）。", "reboot": True,
                "license": "開放原始碼（驅動 GPLv2、USBPcapCMD BSD-2）"},
}
jobs = {}


def _run(args, timeout=30):
    return subprocess.run(args, capture_output=True, timeout=timeout, creationflags=capture.NOWIN)


def _ps(script, *args, timeout=60):
    """Run PowerShell with values passed through the environment, never interpolated into the script."""
    env = {**os.environ, **{f"TL_{i}": a for i, a in enumerate(args)}}
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8;" + script],
                       capture_output=True, timeout=timeout, creationflags=capture.NOWIN, env=env)
    return r.stdout.decode("utf-8", "replace").strip()


def service_state(name):
    out = _run(["sc", "query", name]).stdout.decode("mbcs", "replace") if WIN else ""
    m = re.search(r":\s+(\d)\s+[A-Z_]+\s*\r?\n\s+\(", out) or re.search(r"STATE\s*:\s*(\d)", out)
    return {"1": "stopped", "4": "running"}.get(m[1], "other") if m else None


def _uninstall_entry(title):
    if not WIN:
        return None
    import winreg
    for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
        try:
            root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", 0, winreg.KEY_READ | view)
        except OSError:
            continue
        for i in range(winreg.QueryInfoKey(root)[0]):
            try:
                with winreg.OpenKey(root, winreg.EnumKey(root, i)) as k:
                    if str(winreg.QueryValueEx(k, "DisplayName")[0]).lower().startswith(title.lower()):
                        def val(n):
                            try:
                                return str(winreg.QueryValueEx(k, n)[0])
                            except OSError:
                                return ""
                        return {"version": val("DisplayVersion"), "uninstall": val("UninstallString")}
            except OSError:
                continue
    return None


def status():
    out = []
    for key, d in DRIVERS.items():
        e = _uninstall_entry(d["title"]) if WIN else None
        svc = service_state(d["service"]) if WIN else None
        usable = bool(capture.pcap_lib()) if key == "npcap" else bool(capture.usbpcap_cmd())
        installed = bool(e or svc or usable)
        if not WIN:
            note = "此平台使用系統的 libpcap" if key == "npcap" else "Linux 請載入 usbmon 核心模組（modprobe usbmon）"
        elif not installed:
            note = "尚未安裝"
        elif key == "usbpcap" and not capture.usbpcap_devs():
            note = "已安裝，但尚未偵測到根集線器；請重新開機以啟用驅動"
        elif svc == "stopped" and key == "npcap":
            note = "驅動服務已停止"
        else:
            note = "可正常使用" if usable else "安裝不完整"
        out.append({"id": key, **{k: d[k] for k in ("title", "role", "desc", "site", "license", "reboot")}, "installed": installed, "usable": usable,
                    "version": (e or {}).get("version", "") or (capture.pcap_version() or "" if key == "npcap" and usable else ""), "service": svc,
                    "note": note, "can_uninstall": bool(e and e["uninstall"]), "job": jobs.get(key), "windows": WIN})
    return out


def latest_url(key):
    if key == "npcap":
        html = urllib.request.urlopen(urllib.request.Request("https://npcap.com/", headers=UA), timeout=20).read().decode("utf-8", "replace")
        v = max(re.findall(r"dist/npcap-(\d+(?:\.\d+)+)\.exe", html), key=lambda s: tuple(map(int, s.split("."))))
        return f"https://npcap.com/dist/npcap-{v}.exe", v
    j = json.load(urllib.request.urlopen(urllib.request.Request("https://api.github.com/repos/desowin/usbpcap/releases/latest", headers=UA), timeout=20))
    a = next(x for x in j["assets"] if re.fullmatch(r"USBPcapSetup-[\d.]+\.exe", x["name"]))
    if not a["browser_download_url"].startswith("https://github.com/desowin/usbpcap/releases/download/"):
        raise RuntimeError("非預期的下載位置")
    return a["browser_download_url"], j["tag_name"]


def verify(path, key):
    out = _ps("$s=Get-AuthenticodeSignature -LiteralPath $env:TL_0; if($s.SignerCertificate){$n=$s.SignerCertificate.GetNameInfo('SimpleName',$false)}; \"$($s.Status)|$n\"", path)
    st, _, signer = out.partition("|")
    if st != "Valid" or signer.strip() not in DRIVERS[key]["signer"]:
        raise RuntimeError(f"數位簽章驗證失敗（狀態 {st or '未知'}，簽署者 {signer or '無'}），已拒絕執行")
    return signer.strip()


def runas(exe, params=""):
    r = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params or None, None, 1)
    if r <= 32:
        raise RuntimeError("使用者取消了 UAC 授權" if r == 5 else f"無法啟動（代碼 {r}）")


def install(key, folder):
    if not WIN:
        raise RuntimeError("僅支援 Windows")
    if jobs.get(key, {}).get("state") == "busy":
        return
    job = jobs[key] = {"state": "busy", "msg": "正在查詢最新版本…", "pct": 0}

    def work():
        try:
            url, ver = latest_url(key)
            os.makedirs(folder, exist_ok=True)
            path = os.path.join(folder, url.rsplit("/", 1)[1])
            job["msg"] = f"正在下載 {ver}…"
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r, open(path, "wb") as f:
                total, n = int(r.headers.get("Content-Length") or 0), 0
                while x := r.read(65536):
                    f.write(x)
                    n += len(x)
                    job["pct"] = round(n * 100 / total) if total else 0
            job["msg"] = "正在驗證數位簽章…"
            signer = verify(path, key)
            job["msg"] = f"簽章有效（{signer}），等待 UAC 授權…"
            runas(path)
            job.update(state="done", msg="安裝精靈已開啟，請依畫面完成安裝，再按「重新偵測」" + ("；完成後需重新開機" if DRIVERS[key]["reboot"] else ""))
        except Exception as e:
            job.update(state="error", msg=str(e))
    threading.Thread(target=work, daemon=True).start()


def uninstall(key):
    e = _uninstall_entry(DRIVERS[key]["title"])
    if not e or not e["uninstall"]:
        raise RuntimeError("找不到解除安裝程式")
    runas(e["uninstall"].strip().strip('"'))


def service(key, action):
    if action not in ("start", "stop"):
        raise ValueError("未知動作")
    runas("sc.exe", f"{action} {DRIVERS[key]['service']}")


# ---------------------------------------------------------------- python packages
PKGS = {"aiohttp": "Web 伺服器與 WebSocket", "psutil": "網路介面與程序對應", "cryptography": "QUIC Initial 解密、X.509 憑證解析"}


def packages():
    out = []
    for n, d in PKGS.items():
        try:
            v = metadata.version(n)
        except metadata.PackageNotFoundError:
            v = None
        out.append({"name": n, "version": v, "desc": d})
    return {"python": sys.version.split()[0], "exe": sys.executable, "venv": sys.prefix != sys.base_prefix, "frozen": FROZEN, "packages": out}


def check_updates():
    out = {}
    for n in PKGS:
        j = json.load(urllib.request.urlopen(urllib.request.Request(f"https://pypi.org/pypi/{n}/json", headers=UA), timeout=20))
        out[n] = j["info"]["version"]
    return out


def upgrade(name):
    if FROZEN:
        raise RuntimeError("打包版無法個別更新套件，請更新整個程式")
    if name not in PKGS:
        raise ValueError("不在允許清單內的套件")
    if sys.prefix == sys.base_prefix:
        raise RuntimeError("目前不在 venv 內執行，為避免影響系統 Python，已取消")
    r = _run([sys.executable, "-m", "pip", "install", "-U", "--disable-pip-version-check", name], 300)
    if r.returncode:
        raise RuntimeError(r.stderr.decode("utf-8", "replace")[-400:])
    return "更新完成，重新啟動程式後生效"


def os_usb_devices():
    if not WIN:
        return []
    out = _ps("Get-CimInstance Win32_PnPEntity -Filter \"PNPDeviceID LIKE 'USB%'\" | Select-Object Name,PNPDeviceID,Status,Manufacturer,PNPClass | ConvertTo-Json -Compress")
    j = json.loads(out or "[]")
    rows = []
    for d in j if isinstance(j, list) else [j]:
        m = re.search(r"VID_([0-9A-F]{4})&PID_([0-9A-F]{4})", d.get("PNPDeviceID") or "", re.I)
        rows.append({"name": d.get("Name") or "", "vid": m[1].lower() if m else "", "pid": m[2].lower() if m else "", "status": d.get("Status"), "maker": d.get("Manufacturer") or "",
                     "cls": d.get("PNPClass") or "", "id": d.get("PNPDeviceID")})
    return rows

````
