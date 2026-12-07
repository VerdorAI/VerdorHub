# VerdorHub (幽篁中继服务)

`VerdorHub` 是幽篁（Verdor）的零知识中继（Relay）与极简账号节点中心，采用纯 Go 零 CGO 单二进制与单端口架构（`HTTP/h2c` + `Connect-Web` + `WebSocket` 盲转发）。

- **官方主页**：https://verdor.dev
- **源码仓库**：https://github.com/VerdorAI/VerdorHub
- **多架构支持**：`linux/amd64`、`linux/arm64`

## 快速启动

### 拉取镜像

```bash
# GHCR（主开源源）
docker pull ghcr.io/verdorai/verdor-hub:latest

# 或从 Docker Hub 拉取（替换为实际发布命名空间）
docker pull <namespace>/verdor-hub:latest
```

### 使用 Docker Run 启动

```bash
docker run -d \
  --name verdor-hub \
  --restart unless-stopped \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  -p 127.0.0.1:8787:8787 \
  -v verdor_hub_data:/var/lib/verdor-hub \
  --tmpfs /tmp:size=16m,mode=1777 \
  -e VERDOR_HUB_REGISTRATION_MODE=closed_single_owner \
  -e VERDOR_HUB_MFA_REQUIRED=true \
  ghcr.io/verdorai/verdor-hub:latest
```

初始化唯一主账号（所有长期 `vhub_` 节点令牌均在控制台签发一次性接入链接 `https://<hub>#<vhubn_...>` 后，于宿主机经桌面端或 `verdor-cli hub pair <链接>` 兑换生成）：

```bash
printf '你的高强度密码\n' | docker exec -i verdor-hub \
  verdor-hub init-owner --data-dir /var/lib/verdor-hub --username admin --password-stdin

# 查看已接入节点与长期 vhub_ 令牌脱敏清单：
docker exec verdor-hub verdor-hub token list --data-dir /var/lib/verdor-hub --username admin
docker exec verdor-hub verdor-hub node list --data-dir /var/lib/verdor-hub --username admin
```

## 关键环境变量

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `VERDOR_HUB_DATA_DIR` | `/var/lib/verdor-hub` | 数据目录（需 `0700`、UID `10001:10001`） |
| `VERDOR_HUB_LISTEN_ADDR` | `0.0.0.0:8787` | 容器内单端口监听地址 |
| `VERDOR_HUB_STORAGE_DRIVER` | `sqlite` | `sqlite` 或 `postgres` |
| `VERDOR_HUB_REGISTRATION_MODE` | `closed_single_owner` | `closed_single_owner` 或 `open` |
| `VERDOR_HUB_MFA_REQUIRED` | `true` | 强制二次验证（TOTP / Passkey / 恢复码） |
| `VERDOR_HUB_WEBAUTHN_RP_ID` | 空 | WebAuthn Passkey 依赖方域名 |
| `VERDOR_HUB_CORS_ALLOWED_ORIGINS` | 空 | 独立部署 Web SPA 精确 Origin 列表（禁 `*`） |
| `VERDOR_HUB_TRUSTED_PROXIES` | 空 | 可信反向代理 CIDR（如 `127.0.0.1/32,::1/128`） |

> 公网部署请务必通过宿主机 Caddy / Nginx 终结 HTTPS/WSS 证书后再反代至 `127.0.0.1:8787`。详细配置与反代模板见源码仓库 `deploy/` 目录与工程运维手册。
