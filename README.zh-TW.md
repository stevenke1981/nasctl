# nasctl

`nasctl` 是透過 DSM 7 Web API，在命令列稽核、強化與操作 Synology NAS 的工具。它也能當作
Model Context Protocol（MCP）伺服器執行，讓 AI 助理使用唯讀工具查看 NAS。

nasctl 是獨立專案，與 Synology Inc. 沒有隸屬關係，也未獲其背書或支援。Synology 與 DSM 為其
所有人之商標。

## 安裝

Windows、Linux 與 macOS 的現成程式放在
[發行頁面](https://github.com/stevenke1981/nasctl/releases/latest)：解壓縮後把 `nasctl` 放到 `PATH` 中的資料夾即可。

若要自己編譯：

需要較新的 Rust 穩定版工具鏈（Rust 1.95 以上）。

```
git clone https://github.com/stevenke1981/nasctl.git
cd nasctl
cargo install --path .
```

## 五分鐘上手

```
nasctl setup          # 寫入設定、登入一次並釘選憑證
nasctl doctor         # 檢查設定、位址、憑證、登入與權限
nasctl status         # 型號、DSM 版本、開機時間、安全公告
nasctl health         # 硬碟、儲存空間、磁碟區、UPS、CPU、記憶體
nasctl incident       # 針對已知攻擊的稽核（唯讀）
nasctl alert --no-update   # 跑一輪所有檢查，不儲存任何狀態
```

`nasctl <指令> --help` 會列出該指令的選項。加上 `--json` 可輸出機器可讀的結果。`--yes` 代為回答
確認，`--no-input` 永不詢問（改以結束碼 3 回報）。

定期檢查請見 [docs/alerts.md](docs/alerts.md)；AI 助理請見 [docs/mcp.md](docs/mcp.md)（兩份文件為英文）。

## 指令

| 指令 | 功能 |
|---|---|
| `setup` | 寫入設定、登入一次並釘選憑證 |
| `doctor` | 檢查設定、位址、憑證、登入與權限 |
| `login`、`logout` | 保留或結束工作階段；可選擇儲存或刪除密碼 |
| `whoami` | 顯示目前的登入方式 |
| `trust` | 列出或重設受信任的 TLS 憑證 |
| `config` | 建立或顯示設定 |
| `api` | 呼叫任何 DSM Web API |
| `status` | 型號、DSM 版本、開機時間與安全公告 |
| `health` | 硬碟、儲存空間、磁碟區、UPS、CPU 與記憶體 |
| `storage` | RAID 成員、遺失的硬碟，以及儲存空間降級的原因 |
| `services` | 檔案服務、SSH、QuickConnect 與自動封鎖 |
| `inventory` | 共用資料夾、套件、使用者、容器與排程工作 |
| `logs` | 依帳號與位址整理的登入紀錄 |
| `beep` | NAS 為何嗶嗶叫，以及如何靜音 |
| `discover` | 在區域網路中尋找 Synology 裝置 |
| `exposure` | 測試區域網路與公網位址上哪些連接埠有回應 |
| `volume` | 列出磁碟區或變更其存取時間設定 |
| `pkg` | 列出、啟動、停止、安裝或解除安裝套件 |
| `incident` | 針對已知攻擊稽核；修復與圍堵 |
| `ransom-scan` | 在共用資料夾中搜尋勒索軟體痕跡 |
| `docker` | 容器、映像檔、日誌與 compose 專案 |
| `fs` | 列出、上傳、下載與刪除檔案 |
| `root-exec` | 以 root 身分執行一次腳本 |
| `net` | 顯示網路或變更網路介面 |
| `time` | 顯示或設定時區與時間伺服器 |
| `task` | 排程工作 |
| `upgrade` | 檢查、下載與安裝 DSM 更新 |
| `alert` | 檢查健康與安全；將變化推送到 webhook |
| `mcp` | 以 stdio 執行的 Model Context Protocol 伺服器 |

## 安全規則

- 會變更 NAS 或難以復原的指令會先詢問。搭配 `--no-input` 時結束碼為 3；`--yes` 代為回答。
- MCP 伺服器與不帶 `--push` 的 `alert` 絕不寫入 NAS。MCP 的連線不論指令如何都會拒絕寫入。
- 密碼、權杖、工作階段 ID 與 webhook 位址都屬機密：不會被印出、寫入日誌，也不會出現在錯誤訊息或
  程序參數中。
- 帳號名稱、日誌內容、檔案與容器名稱來自 NAS，顯示在終端機前會先跳脫。序號與 MAC 位址不會被印出。
- 變更設定後會讀回確認；不會因為 DSM 回答「success」就當作成功。
- 讀不到的部分會標示為「無法讀取」並附上原因，絕不顯示為正常，也不會讓報告的其他部分消失。
  `alert` 遵循相同規則。
- 結束碼：0 正常、1 失敗或需要注意、2 用法錯誤、3 需要輸入、4 登入被拒、5 被自動封鎖、
  6 無法連線、7 憑證已變更。
- 沒有遙測。nasctl 只連線到你設定的位址（`upgrade` 另會連到 Synology 的下載服務，
  `alert --push` 會連到你的 webhook）。

## 尚未在真實 NAS 上試過的部分

nasctl 的任何指令都還沒有在真實的 NAS 上執行過。程式依據 Synology 的公開文件與關於 DSM 7.1 至 7.4
的公開資料撰寫，只對模擬的 DSM 測試過。欄位名稱、回應格式與 DSM 的行為在你的機型與版本上可能不同；
讀不懂回應的檢查會明說，而不會當作通過，但會變更設定的指令仍可能做錯事。

請先從只讀取的指令開始：`doctor`、`status`、`health`、`storage`、`services`、`inventory`、`logs`、
`incident`（稽核）、`ransom-scan` 與 `alert --no-update`。會變更設定的指令請依風險由高到低小心使用：
`upgrade`（NAS 會重新啟動）、`net`（位址設錯可能切斷你自己的連線）、`incident fix`（尤其是防火牆
那一步）、`root-exec` 與其他 root 腳本、`pkg` 與 `volume`。執行前請先有最新備份，並能實際走到 NAS
旁邊操作（有螢幕，或至少能按電源鍵，並能從區域網路連到它）。

root 腳本（`root-exec`、`net`、`incident contain`，以及 `incident fix` 的 `admin` 步驟）需要在設定中
指定 `deploy.stage_dir`：一個帳號可寫入的 File Station 資料夾，例如 `/docker/.nasctl`。管理員可以在
腳本執行時讀到它，所以不要把機密放進腳本。

## 授權

MIT，見 [LICENSE](LICENSE)。
