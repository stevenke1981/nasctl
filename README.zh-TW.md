# nasctl

`nasctl` 是透過 DSM 7 Web API，在命令列稽核、強化與操作 Synology NAS 的工具。它也能當作
Model Context Protocol（MCP）伺服器執行，讓 AI 助理使用唯讀工具查看 NAS。

nasctl 是獨立專案，與 Synology Inc. 沒有隸屬關係，也未獲其背書或支援。Synology 與 DSM 為其
所有人之商標。

## 安裝

需要較新的 Rust 穩定版工具鏈（Rust 1.95 以上）。

```
git clone <本儲存庫>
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

## 授權

MIT，見 [LICENSE](LICENSE)。
