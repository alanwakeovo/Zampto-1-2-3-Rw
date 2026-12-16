# Zampto Multi-Account Keepalive

基于 **GitHub Actions Matrix 隔离 + sing-box 多协议代理 + Playwright + Telegram Bot** 的 Zampto 免费服务器自动续期（Renew）、离线检测自启动（Offline -> Start）及截图通知项目。

## 核心特性

- **账号级物理与网络隔离**：通过 GitHub Actions `strategy.matrix` 为每个账号单独分配一台临时 Ubuntu Runner，互不共享进程、缓存、Cookie 或网络出口；单个账号异常不会中断其他账号（`fail-fast: false`）。
- **专属 sing-box 代理出口**：每个账号可绑定独立的代理节点，内置主流协议分享链接解析，支持：
  - `vless://`（支持 Reality / TLS / WS / gRPC / HTTPUpgrade / Vision Flow）
  - `hy2://` / `hysteria2://`（支持 TLS / Salamander 混淆 / 上下行带宽参数）
  - `trojan://`（支持 TLS / WS / gRPC）
  - `ss://`（支持 SIP002 与传统 Base64 格式）
  - `vmess://`（支持标准 v2rayN Base64 JSON 链接）
  - 也支持通过 `proxy_outbound` 字段直接传入任意自定义 `sing-box` outbound JSON 对象。
- **错峰执行（Jitter）**：每个定时任务启动后默认随机延迟 5~300 秒，避免所有账号在同一时刻集中访问目标站点。
- **自动续期与离线拉起**：
  1. 自动进入 `https://dash.zampto.net/server?id=<server_id>` 点击 **Renew Server** 并截取续期结果页。
  2. 自动进入对应服务器的 **Console** 页面，检测若处于 `Offline` 状态则点击 **Start** 启动并截图。
- **Telegram 图文报告**：通过 `sendMediaGroup` / `sendPhoto` 自动推送出口 IP、续期状态、运行状态以及完整截图；发生异常时也会回传现场截图便于排查。

## 项目目录结构

所有代码文件均位于仓库根目录（无 `src/` 子目录）：

```text
.
├── .github/
│   └── workflows/
│       └── keepalive.yml     # GitHub Actions 定时触发与 Matrix 隔离编排
├── main.py                   # 单任务主入口（延迟错峰 -> 启动代理 -> 保活 -> 推送）
├── proxy_manager.py          # sing-box 代理链接解析与本地代理生命周期管理
├── zampto_client.py          # Playwright 登录、Renew 续期、Console 离线检查与启动
├── notifier.py               # Telegram Bot API 图文消息推送
├── accounts.example.json     # 账号与代理映射配置示例
├── requirements.txt          # Python 依赖列表
├── .gitignore                # 防止误提交本地密钥与截图
└── README.md                 # 项目说明文档
```

## 快速部署（GitHub Actions）

### 1. 创建私有仓库并上传文件

1. 在 GitHub 上新建一个 **Private（私有）** 仓库（强烈建议设为私有）。
2. 将本项目所有文件上传至仓库根目录（确保 `.github/workflows/keepalive.yml` 路径完整）。

### 2. 配置 GitHub Secrets

打开仓库的 **Settings -> Secrets and variables -> Actions -> New repository secret**，添加以下 3 个 Secret：

| Secret 名称 | 必填 | 说明 |
| :--- | :--- | :--- |
| `ACCOUNTS_JSON` | 是 | JSON 数组，定义每个账号的登录信息、服务器 ID 与专属代理节点 |
| `TG_BOT_TOKEN` | 是 | 从 `@BotFather` 获取的 Telegram Bot Token |
| `TG_CHAT_ID` | 是 | 接收通知的个人或群组 Chat ID（可通过 `@userinfobot` 获取） |

### 3. `ACCOUNTS_JSON` 字段说明

参考根目录下的 `accounts.example.json`：

```json
[
  {
    "name": "acc_01",
    "email": "user1@example.com",
    "password": "your_password",
    "server_ids": ["18549"],
    "proxy_uri": "vless://uuid@host:443?security=reality&pbk=xxx&fp=chrome&sni=example.com&sid=xxx&flow=xtls-rprx-vision#node1",
    "timezone": "America/New_York",
    "locale": "en-US"
  },
  {
    "name": "acc_02",
    "email": "user2@example.com",
    "password": "your_password",
    "server_id": "19002",
    "proxy_uri": "hy2://password@host:443?sni=example.com#node2",
    "timezone": "Asia/Tokyo",
    "locale": "ja-JP"
  }
]
```

字段说明：

- `name`：账号备注名，会显示在日志和 Telegram 通知中。
- `email` / `password`：Zampto 登录邮箱与密码。
- `storage_state`（可选）：Playwright 导出的浏览器会话 JSON 字符串或 Base64 编码字符串。配置后将优先复用已有登录态，减少重复触发登录页验证。
- `server_id` 或 `server_ids`：单个服务器 ID（字符串）或多个服务器 ID（数组），可在 `dash.zampto.net/server?id=18549` 的 URL 中查看。
- `proxy_uri`：该账号专属的代理分享链接（支持 `vless://`、`hy2://`、`hysteria2://`、`trojan://`、`ss://`、`vmess://`）。
- `proxy_outbound`（可选，替代 `proxy_uri`）：直接提供完整的 `sing-box` `outbound` JSON 对象，适合自定义协议（如 TUIC、WireGuard 等）。
- `timezone` / `locale`（可选）：浏览器时区与语言，建议与该账号代理节点所在地区保持一致（默认 `UTC` / `en-US`）。

### 4. 手动触发测试

进入仓库 **Actions -> Zampto Multi-Account Keepalive -> Run workflow**：

- 勾选 **跳过随机延迟（skip_jitter）** 可立即执行，无需等待 5~300 秒随机休眠。
- 运行完成后，在 Telegram 中确认是否收到各账号的出口 IP、续期截图和 Console 状态截图。

## 本地调试

如需在本地电脑调试页面选择器或观察浏览器行为（需本机已安装 `sing-box` 并加入 `PATH`）：

```bash
pip install -r requirements.txt
playwright install chromium

cp accounts.example.json accounts.json
# 编辑 accounts.json 填入真实测试配置

export TG_BOT_TOKEN="你的Token"
export TG_CHAT_ID="你的ChatID"

# 调试第 0 个账号，跳过随机延迟并显示浏览器窗口
python3 main.py --config accounts.json --index 0 --no-jitter --headed
```

## 注意事项与合规说明

1. **Cloudflare Turnstile 验证**：Zampto 登录页（`dash.zampto.net/auth/login`）启用了 Cloudflare Turnstile 人机验证。本项目不包含任何绕过验证码或规避安全验证的代码。如果在无头浏览器中登录被拦截，脚本会自动截取登录页并推送至 Telegram 提醒；建议在本地完成登录后导出有效的浏览器 `storage_state` 填入配置，或按平台要求手动完成验证。
2. **定时策略**：Zampto 免费服务器需每 2 天续期一次，工作流默认每天 UTC `03:17` 执行一次，留出 24 小时容错窗口。你也可以在 `.github/workflows/keepalive.yml` 中调整 `cron` 表达式。
3. **节点与平台条款**：请确保所配置的 `sing-box` 代理节点可用且稳定，并在使用过程中遵守 Zampto 平台的服务条款与资源使用规范。
