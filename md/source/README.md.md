# `README.md`

- SHA-256: `6d1ce9c51187f807c696a370f5e8aec92a938482133ef29eb195b4bf0fb8f5ba`
- EOL: `lf`

````markdown
# Tapline — 網路與 USB 封包分析器

類似 Wireshark 加 USB Monitor 的桌面工具：擷取、儲存、過濾與分析網路及 USB 封包。後端為 Python，介面為純 HTML / CSS / JavaScript，在瀏覽器中操作，所有資料只在本機處理。

## 快速開始

需求：Windows 10 / 11、Python 3.11 以上。

| 檔案 | 用途 |
|---|---|
| `start.bat` | 啟動程式。首次執行會自動建立 `.venv` 並下載相依套件 |
| `pack.bat` | 開啟打包工具視窗，產生免安裝 Python 的 EXE / ZIP |

沒有驅動也能試用：在「擷取」頁勾選「模擬流量」，或開啟既有的 pcap / pcapng 檔。

## 擷取引擎

| 來源 | 需要 | 範圍 |
|---|---|---|
| Npcap | 安裝 Npcap | 乙太網路、Wi-Fi、Loopback 完整封包，支援 BPF 擷取過濾器 |
| Raw Socket | 系統管理員權限 | 免安裝驅動；僅 IPv4，無乙太網路標頭，不支援 BPF |
| USBPcap | 安裝 USBPcap、重新開機、系統管理員權限 | USB 根集線器上的所有傳輸 |
| 模擬流量 | 無 | 合成的網路與 USB 封包，用於試用與測試 |

「驅動」頁可下載、更新、移除 Npcap 與 USBPcap。安裝程式只從官方來源取得，數位簽章與簽署者不符時會拒絕執行，並由官方安裝精靈完成安裝。

## 功能

- **封包檢視**：大量封包虛擬捲動、協定樹與 hex 雙向對照、自訂欄位、排序、配色規則、標記、註解、時間參考點
- **顯示過濾器**：Wireshark 風格語法、自動完成、即時檢查、右鍵套用、儲存常用過濾器
- **網路協定**：Ethernet、VLAN、ARP、IPv4/6、TCP、UDP、ICMP、DNS、DHCP、HTTP、WebSocket、TLS、QUIC、MQTT、Modbus/TCP、SMB2、SSH、FTP、SMTP、SIP、SNMP、NTP、STUN、VXLAN 等
- **USB**：描述元、控制傳輸、HID、Mass Storage / SCSI、CDC 序列資料，自動識別裝置與端點
- **TCP 分析**：重傳、重複 ACK、遺失區段、零視窗、RTT，以及序號、吞吐量、視窗圖表
- **分析**：I/O 圖表、協定階層、對話、端點、時序圖、追蹤資料流、HTTP 物件匯出、TLS JA3 / JA4、程序流量對應
- **洞察**：明文密碼、連接埠掃描、ARP 衝突、過時 TLS、高重傳率、USB 錯誤等規則
- **檔案**：讀取 pcap / pcapng / gz，儲存 pcapng / pcap，匯出 CSV / JSON / 純文字；長時間擷取可分檔並保留最新數個

## 過濾器範例

```text
ip.addr == 192.168.1.0/24 && tcp.port in {80, 443, 8000..8100}
http.request.method == "POST" and http.host contains "example"
tls.handshake.extensions_server_name matches "\.example\.com$"
tcp.analysis.retransmission || dns.time > 200
usb.idVendor == 0x046d && usb.transfer_type == interrupt
eth.src[0:3] == 00:0c:29
process.name == "chrome.exe"
```

## 已知限制

- TLS 與 QUIC 的應用資料不會解密；QUIC 只解開 Initial 封包以取得 SNI。
- 單機處理量約每秒一萬個封包（視 CPU 而定），超過時會先佇列，佇列滿後計入「遺失」。高流量請搭配 BPF。
- 802.11 監聽模式的無線標頭不解析。

## 安全性

服務只綁定 `127.0.0.1`，API 需要每次啟動時產生的權杖，並檢查 Host 標頭以防範 DNS rebinding。擷取檔可能含有密碼等敏感資料，請妥善保管。僅擷取您有權監看的網路與裝置。

## 開發

```text
.venv\Scripts\python -m unittest discover -s tests
pack.bat --build            以預設選項直接打包，不開視窗
```

| 路徑 | 內容 |
|---|---|
| `app/dissect/` | 協定解析器 |
| `app/capture.py` | 擷取引擎 |
| `app/filter.py`、`app/fields.py` | 過濾語言與欄位表 |
| `app/session.py`、`app/analysis.py` | 封包儲存、檢視與統計 |
| `app/drivers.py` | 驅動與套件管理 |
| `web/` | 使用者介面 |
| `md/` | 專案文件與原始碼快照，可用來還原整個程式，見 [md/README.md](md/README.md) |

修改程式後請執行 `python tools/md_snapshot.py export` 更新快照。

Npcap 與 USBPcap 為第三方軟體，不隨本專案散布，使用時請遵守各自授權。

````
