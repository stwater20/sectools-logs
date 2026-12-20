# SecTools Log Lab 日誌分析室

[![Log Lab 日誌分析室｜SecTools](./share.png)](https://logs.sectools.tw/)

[開啟日誌分析室](https://logs.sectools.tw/) · 繁體中文 · 免安裝 · 本機處理

把 Web 存取、Linux 驗證、Windows 事件與 Cloudflare 邊緣紀錄放進同一條時間軸。適合釐清一次異常的前因後果、複習事件調查流程，或在不交出原始檔案的前提下整理報告。

## 先用兩分鐘走一次調查流程

1. 開啟「範例 · 混合日誌」，查看 1,626 筆合成事件。範例使用文件保留 IP 與虛構主機。
2. 將「全部事件」換成「短時間多次失敗」，在來源排行找到重複出現的位址。
3. 點開其中一筆事件，選擇「查看前後 5 分鐘」。這會清除其他篩選，方便比對不同來源的同時段事件。
4. 點選任一時段、標記或來源來縮小範圍。搜尋欄同時查找原文及判讀原因。圖表會保留該維度的對照組，例如選擇來源時仍顯示其他來源的相對排名。
5. 匯出目前選取的全部頁面。CSV 和 JSON 預設使用來源代號，省略帳號、路徑與動作。時間一律使用 UTC。匯出前請檢查時間和識別資訊是否適合分享。

## 異常高峰和書籤

時間軸會以滑動視窗找出注意與警示合計最多的連續五分鐘。若合計相同，先選警示多的區間，再選較早的時段。點「定位高峰」查看同一時段符合現有條件的事件。在詳情加入書籤，然後「只看書籤」即可跨時段比對和匯出。更換或清除資料、重新整理時會移除所有書籤。

## 自己的資料

拖曳一或多份檔案至頁面，或選「貼上文字」。確認來源的預設時區與年份，匯入後點「已解析」查看略過的紀錄與原因。全批依事件時間排序，保留重複紀錄。切換範例、匯入新檔、重新整理或清除資料均可取代目前的分析。

| 來源 | 可辨識的匯出欄位或格式 |
| --- | --- |
| Apache、Nginx | Common / Combined，可含虛擬主機前綴。需有時間、來源、引號包住的請求、HTTP 狀態及回應長度。 |
| Linux auth.log / secure | 傳統 syslog 月日時分秒或 ISO 8601，主機名稱及服務前綴。支援 sshd、sudo、PAM 常見訊息。 |
| [Windows Event](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625) | 事件檢視器 XML、CSV，或 PowerShell 投影的 CSV。核心欄位為 EventID / Id 與 TimeCreated / Date and Time。可讀取 TargetUserName、IpAddress 與 Computer 等欄位。EVTX 請先匯出為文字。 |
| [Cloudflare HTTP Logpush](https://developers.cloudflare.com/logs/logpush/logpush-job/datasets/zone/http_requests/) | CSV、JSON 物件、物件陣列、JSONL。使用 ClientIP、EdgeStartTimestamp、EdgeResponseStatus 或 SecurityAction 等欄位。可讀取 Unix 秒、毫秒、微秒、奈秒及 ISO 8601。 |

- 每批最多 8 份檔案。原始總量及解碼後 UTF-8 總量各不得超過 8 MiB。上限 30,000 筆、單筆 32,768 字元、CSV 256 欄。支援 UTF-8、含 BOM 的 UTF-16、Big5。壓縮檔請先解壓縮。
- CSV 支援引號、欄位內換行與雙引號跳脫。非年份開頭的日期按月、日、年解讀。未附時區的時間依匯入設定套用台北或 UTC，跨年 syslog 請先補齊年份。
- XML 讀取器限標準 Event Viewer 事件欄位，不展開 DTD 或外部實體。非標準欄位、其他語系和自訂格式的辨識率可能不同。只有來源主機名稱或 IP 缺失時，驗證重複計數可能不完整。
- 統計採毫秒精度。圖表分桶隨時間跨度和視窗寬度調整，個別時段與來源可交叉篩選。

## 判讀規則

- 注意涵蓋 HTTP 4xx、部分邊緣攔截或驗證、Linux 登入失敗、Windows 警告及安全性事件 4625。
- 警示包含 HTTP 5xx、Windows 重大或錯誤等級、安全性記錄 4740 / 1102，以及同一來源 IP 在滾動五分鐘內第 5 筆及之後的驗證失敗訊息。
- 標記先用完整資料計算。代理 IP、重複紀錄及同一次驗證的不同記錄都可能影響結果。標記用於安排人工查核順序，無法證明已遭入侵或網站安全。

## 資料保護與部署

純 HTML、CSS 及 JavaScript。檔案讀取與解析全程在分頁和專用 Web Worker 內完成。工具不引入第三方函式庫或外部字型，沒有日誌上傳端點或持久化資料庫。Cloudflare 代理可能另加入流量統計腳本。網站供應商仍會接收一般頁面和靜態檔案的 HTTP 請求。使用高度敏感資料前，請在受信任環境檢視原始碼並於本機啟動。

CSV 匯出會對可能被試算表視為公式的開頭字元加上單引號。使用詳細匯出仍有辨識來源的可能。若透過反向代理發布，請停用動態注入、第三方統計和自動改寫程式碼的功能。

在專案根目錄使用 Python 啟動靜態伺服器，開啟 http://127.0.0.1:8079/ 。直接雙擊 HTML 可能受瀏覽器的 Worker 來源限制。

```sh
python3 -m http.server 8079 --bind 127.0.0.1
```

在 Node.js 20 以上版本執行測試，無須安裝套件。

```sh
node --test tests/*.test.js
```

## 設計取捨與同類工具

| 工具 | 借鏡的能力 | Log Lab 的取捨 |
| --- | --- | --- |
| [GoAccess](https://goaccess.io/features) | 主機排行與 HTTP 報告 | 以一次匯入的多份文字檔交叉調查，可與帳號事件比對。持續監控和即時 Web 報告可考慮 GoAccess。 |
| [lnav](https://lnav.org/features) | 自動判別格式與跨檔案時間排序 | 針對四類常見資料，為繁中日期、時間補值和略過訊息提供圖形介面。進階 SQL 和大量檔案可選擇 lnav。 |
| [Logdy](https://logdy.dev/) | 分面篩選與明細檢視 | 瀏覽器開啟後即可分析，匯出預設省略識別欄位。持續處理終端輸出或自訂管線可考慮 Logdy。 |
