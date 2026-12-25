# 06 API 規格

## 共通規則

- 只接受 Host 為 `127.0.0.1` 或 `localhost` 的請求。
- `/api/*` 與 `/ws` 需要權杖：標頭 `X-Token` 或查詢參數 `token`。權杖每次啟動隨機產生，寫在首頁的 `<meta name="token">`。
- 錯誤格式 `{"error": "訊息"}`：400 參數或操作錯誤、403 權杖或 Host 錯誤、410 檢視已失效。
- 擷取內容的下載一律為 `application/octet-stream` 附件，避免在本站來源內執行。

## 狀態與介面

| 方法 | 路徑 | 說明 |
|---|---|---|
| GET | `/` | 首頁，代入權杖 |
| GET | `/api/bootstrap` | 版本、權限、狀態、欄位表、配色、設定、可用解碼器 |
| GET | `/ws` | 推播狀態：running、loading、count、bytes、dropped、queued、epoch、t0、name、saved、message、spark |
| GET | `/api/interfaces` | 介面清單 |
| GET | `/api/counters` | 各網卡累計位元組與封包數 |

## 擷取

| 方法 | 路徑 | 內容 |
|---|---|---|
| POST | `/api/capture/start` | `{interfaces: [id], options}` |
| POST | `/api/capture/stop` | 停止並等待處理完成 |
| POST | `/api/capture/clear` | 清空 |
| GET | `/api/bpf?q=` | 檢查 BPF |

`options`：bpf、promisc、snaplen、buffer (MB)、packets、seconds、mb、usb_devices、record、rotate_mb、keep。

## 封包

| 方法 | 路徑 | 說明 |
|---|---|---|
| GET | `/api/filter?q=` | 檢查過濾器，回傳 `{ok, msg}` |
| POST | `/api/view` | `{filter, sort, desc}` → `{id, count, ms}` |
| GET | `/api/rows?view=&o=&n=&cols=` | 取列，一次最多 500 |
| GET | `/api/locate?view=&no=` | 封包在檢視中的位置 |
| GET | `/api/locate?view=&q=&mode=&from=&dir=` | 搜尋；mode 為 text、hex、regex、filter、marked |
| GET | `/api/packet/{no}` | 協定樹、資料來源（base64）、註解、標記 |
| POST | `/api/packet/{no}/meta` | `{marked, comment}` |
| POST | `/api/mark` | `{filter, on}` 批次標記 |

列為陣列，依序：編號、相對時間、來源、目的、協定、長度、資訊、`[背景色, 文字色]`、標記、註解、介面、程序、間隔、嚴重度、資料流 `種類/編號`、來源名稱、目的名稱、來源埠、目的埠、（有 `cols` 時）自訂欄位值陣列。

協定樹節點：`k` 欄位名、`t` 文字、`o` 位移、`n` 長度、`s` 資料來源編號、`v` 值、`c` 子節點、`sev` 嚴重度。

## 分析

| 方法 | 路徑 | 說明 |
|---|---|---|
| GET | `/api/stats/{kind}?filter=` | summary、hierarchy、conversations、endpoints（後兩者加 `kind=tcp/udp/ip/eth/usb`）、lengths、apps、processes、expert、insights、flow |
| GET | `/api/stats/io?f=&f=&interval=&unit=` | 最多 8 組過濾器；interval 0 為自動 |
| GET | `/api/stats/tcpgraph?stream=` | TCP 圖表資料點 |
| GET | `/api/stats/usb`、`/api/stats/hosts` | USB 裝置、已學到的名稱 |
| GET | `/api/usb/system` | 作業系統上的 USB 裝置 |
| GET | `/api/follow?kind=&id=&dir=&raw=` | 追蹤資料流；`raw=1` 下載 |
| GET | `/api/objects`、`/api/objects/{i}` | HTTP 物件清單與下載 |

## 檔案與設定

| 方法 | 路徑 | 說明 |
|---|---|---|
| GET | `/api/files` | 列出 `captures/` |
| POST | `/api/files/save` | `{name, format, filter, overwrite}`；同名時回傳 `{exists: true}` |
| POST | `/api/files/open`、`/delete`、`/rename` | `{name}`、`{name}`、`{name, to}` |
| POST | `/api/files/upload?name=` | 原始位元組，存入後開啟 |
| GET | `/api/files/download?name=` | 下載 |
| GET | `/api/export?format=&filter=&cols=` | csv、json、txt；上限 200,000 個封包，txt 只輸出前 20,000 個 |
| POST | `/api/settings` | theme、columns、saved_filters、time_format、resolve、layout、recent |
| POST | `/api/colors` | `{rules}` 或 `{reset: true}` |
| POST | `/api/decode_as` | `{map: {"tcp/8081": "http"}}`，會重新解析全部封包 |

## 系統

| 方法 | 路徑 | 說明 |
|---|---|---|
| GET | `/api/drivers` | 驅動狀態與 Python 套件版本 |
| POST | `/api/drivers/{npcap\|usbpcap}/{install\|uninstall\|start\|stop}` | 驅動操作，經 UAC |
| GET | `/api/packages/updates` | 向 PyPI 查最新版本 |
| POST | `/api/packages/upgrade` | `{name}`，僅限允許清單內的套件 |
| POST | `/api/elevate` | 以系統管理員重新啟動 |
| POST | `/api/quit` | 結束程式 |
