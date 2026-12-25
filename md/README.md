# Tapline 專案文件

這個資料夾足以理解、重做，或逐位元組還原整個程式。

## 文件目錄

| 文件 | 內容 |
|---|---|
| [01_需求規格](01_需求規格.md) | 原始需求、功能清單、範圍 |
| [02_系統架構](02_系統架構.md) | 模組、執行緒、儲存、兩階段解析 |
| [03_擷取引擎與檔案格式](03_擷取引擎與檔案格式.md) | Npcap、Raw Socket、USBPcap、pcap / pcapng |
| [04_協定解析](04_協定解析.md) | 協定清單、TCP 分析、TLS / QUIC、USB、擴充方式 |
| [05_過濾器語法](05_過濾器語法.md) | 文法與語意 |
| [06_API規格](06_API規格.md) | HTTP / WebSocket 介面 |
| [07_使用者介面](07_使用者介面.md) | 頁面、視覺、關鍵行為 |
| [08_建置測試與打包](08_建置測試與打包.md) | 執行、相依、測試、打包、驗證狀態 |
| [09_決策與變更紀錄](09_決策與變更紀錄.md) | 決策理由、已修正問題、待辦 |
| [source/](source/) | 每個原始檔各一份 md，含完整內容與 SHA-256 |

## 還原程式

只需要這個 `md` 資料夾與 Python 3.11 以上。

1. 將下列程式存成 `restore.py`，放在 `md` 資料夾**旁邊**。
2. 執行 `python restore.py 新資料夾名稱`。目標資料夾必須不存在或是空的，以免覆蓋既有檔案。
3. 進入新資料夾，執行 `start.bat`。

```python
import hashlib, pathlib, re, sys

src = pathlib.Path(__file__).resolve().parent / "md"
out = pathlib.Path(sys.argv[1]).resolve()
if out.exists() and any(out.iterdir()):
    sys.exit("目標資料夾不是空的，已停止")
count = 0
for md in sorted((src / "source").rglob("*.md")):
    text = md.read_bytes().decode("utf-8").replace("\r\n", "\n")
    m = re.fullmatch(r"# `(.+?)`\n\n- SHA-256: `(\w+)`\n- EOL: `(\w+)`\n\n(`{4,})\w*\n(.*)\n\4\n", text, re.S)
    if not m:
        sys.exit(f"格式錯誤：{md}")
    data = m[5].replace("\n", "\r\n" if m[3] == "crlf" else "\n").encode("utf-8")
    if hashlib.sha256(data).hexdigest() != m[2]:
        sys.exit(f"雜湊不符，文件可能被修改：{md}")
    target = (out / m[1]).resolve()
    if not target.is_relative_to(out):
        sys.exit(f"不安全的路徑：{m[1]}")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    count += 1
print(f"已還原 {count} 個檔案到 {out}")
```

還原的內容不含 `md` 資料夾本身、`.venv`、擷取檔與個人設定。`.venv` 會在首次啟動時重建，屆時需要網路。

## 維護

修改程式後執行：

```text
python tools/md_snapshot.py export    更新 source/
python tools/md_snapshot.py check     檢查 source/ 是否與程式碼一致
```

`source/` 由工具產生，請勿手動編輯。01 到 09 為手寫，行為改變時請一併更新。`tests/test_docs.py` 會在快照過期時失敗。
