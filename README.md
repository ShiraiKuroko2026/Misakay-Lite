# Misakay Lite

Misakay Lite 是单管理员的 TCP/UDP 转发管理台。可以按组管理 Agent，为规则选择入口直出或预设中继线路，并查看节点心跳、配置生效版本及入口流量。Lite 不包含用户套餐、支付或计费功能。

Agent 简介见 [Misakay-Agent](https://github.com/ShiraiKuroko2026/Misakay-Agent)。

## Ubuntu 部署（systemd）

以下以控制端与 HTTPS 反向代理在同一台 Ubuntu 服务器、Agent 在独立 Linux 主机为例。命令中的 `panel.example.com`、`agent.example.com` 和 `AGENT_BIND_IP` 都要替换为实际值。控制端建议 Ubuntu 22.04 或更新版本；Agent 安装脚本支持 Linux `amd64` / `arm64`、systemd 240+。

| 入口 | 监听或连接方式 | 用途 |
| --- | --- | --- |
| Web 管理台 | `127.0.0.1:8080`，仅本机 HTTP | HTTPS 反向代理转发至此；不要直接暴露明文端口 |
| Agent 控制入口 | `https://agent.example.com:8443` | 注册、配置同步和心跳；Agent 直连或使用 TCP 透传，不能走终止 TLS 的 Web/CDN 代理 |
| Agent 下载 | [Misakay-Agent Releases](https://github.com/ShiraiKuroko2026/Misakay-Agent/releases) | 安装脚本从 GitHub 下载并校验二进制，节点需要能访问 GitHub 及其下载域名 |
| Agent 中继 | Agent 主机的 `9443/tcp` | 仅中继或出口节点需要允许对应的上一跳访问 |
| 业务入口 | 转发规则指定的端口和协议 | 外部客户端连接入口 Agent，而不是连接控制端 |

### 1. 准备程序与系统账户

准备内嵌 Web 管理台的控制端程序和仓库提供的 systemd unit。在源码根目录使用 Go 1.25+ 和 Node.js 22 构建：

```bash
(cd web && npm ci && npm run build)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -tags webui -o misakay-server-linux-amd64 ./cmd/server
```

ARM64 控制服务器请将 `GOARCH` 改为 `arm64`，并使用对应产物。在控制服务器上，从包含程序和 `deploy/` 的目录安装：

```bash
sudo apt-get update
sudo apt-get install -y openssl ca-certificates curl
getent passwd misakay >/dev/null || sudo useradd --system --user-group \
  --no-create-home --home-dir /var/lib/misakay --shell /usr/sbin/nologin misakay
sudo install -d -m 0750 -o root -g misakay /etc/misakay/tls
sudo install -m 0755 misakay-server-linux-amd64 /usr/local/bin/misakay-server
sudo install -m 0644 deploy/systemd/misakay-server.service /etc/systemd/system/misakay-server.service
```

新生成的脚本从 [Misakay-Agent v0.1.0](https://github.com/ShiraiKuroko2026/Misakay-Agent/releases/tag/v0.1.0) 下载对应架构的二进制并校验 SHA-256；控制端无需托管二进制。已发出的旧脚本仍用原控制端下载入口，可保留 `MISAKAY_AGENT_DIR` 和原文件直到旧脚本过期，或改用新生成的脚本。不要把源码目录当作状态或证书目录。

### 2. 配置 Agent TLS 和节点 CA

控制端的 `server.crt` / `server.key` 用于 Agent HTTPS；证书的 SAN 必须匹配 Agent 实际访问的域名或 IP（用 IP 连接时需要 IP SAN）。可用受系统信任的证书，`server.crt` 应包含所需中间证书；也可使用私有 CA 签发，并将其**公开 CA 证书**安装为 `server-ca.crt`。Web 反向代理的证书与这里相互独立。

节点 CA 用于签发 Agent 身份证书。已有部署应保留原节点 CA，新部署可在可信工作目录生成一张自签 CA：

```bash
umask 077
openssl req -x509 -newkey ed25519 -noenc -days 3650 \
  -subj '/CN=Misakay Node CA' \
  -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout node-ca.key -out node-ca.crt
```

没有现成的 Agent HTTPS 证书时，可用单独的私有 CA 签发。以下以 DNS SAN 为例；若 Agent 通过 IP 连接，将 `DNS:agent.example.com` 换成 `IP:实际地址`。不要在已有证书的目录执行。

```bash
umask 077
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 3650 \
  -subj '/CN=Misakay Agent HTTPS CA' \
  -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout server-ca.key -out server-ca.crt
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
  -subj '/CN=agent.example.com' -keyout server.key -out server.csr
openssl x509 -req -in server.csr -CA server-ca.crt -CAkey server-ca.key -CAcreateserial \
  -days 365 -sha256 -out server.crt \
  -extfile <(printf '%s\n' 'subjectAltName=DNS:agent.example.com' \
    'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' 'extendedKeyUsage=serverAuth')
```

上例使用 Bash。`server-ca.key` 只用于签发，请离线保管，不部署到控制端或 Agent。将 Agent 服务端证书和私钥与节点 CA 文件安装到控制服务器：

```bash
sudo install -m 0640 -o root -g misakay server.crt server.key node-ca.crt node-ca.key /etc/misakay/tls/
# 如果 Agent HTTPS 使用私有 CA：
# sudo install -m 0640 -o root -g misakay server-ca.crt /etc/misakay/tls/
```

节点 CA 私钥需要由控制端读取才能自动签发；不得传到 Agent 或上传到仓库。`MISAKAY_SERVER_CA` 指的是校验 **Agent HTTPS 服务端证书**的信任锚，不是节点 CA。

### 3. 配置环境并启动控制端

仅在**首次安装且文件不存在**时执行下面的命令；它生成 64 字符的随机管理员 Token，不在终端回显。升级时直接编辑现有配置，不要覆盖 Token。

```bash
sudo sh -c 'set -eu; umask 077; set -C; token=$(openssl rand -hex 32); printf "MISAKAY_ADMIN_TOKEN=%s\n" "$token" > /etc/misakay/server.env'
sudoedit /etc/misakay/server.env
```

保留 `MISAKAY_ADMIN_TOKEN` 行，并添加以下几行。Agent HTTPS 使用系统已信任的证书时，不设置 `MISAKAY_SERVER_CA`：

```ini
MISAKAY_PUBLIC_URL=https://agent.example.com:8443
MISAKAY_NODE_CA_KEY=/etc/misakay/tls/node-ca.key
# 仅私有 CA 场景取消注释：
# MISAKAY_SERVER_CA=/etc/misakay/tls/server-ca.crt
```

随附 unit 默认将两个入口都绑定在回环。远程 Agent 使用时，运行 `sudo systemctl edit misakay-server`，贴入以下内容，**只把 `AGENT_BIND_IP` 换成本机实际可供 Agent 访问的网卡地址**，不要修改 Web 绑定。若经 NAT，绑定本机地址、在边界转发 `8443/tcp`，并令 `MISAKAY_PUBLIC_URL` 使用 Agent 实际可达的地址。优先使用管理网络并限制访问来源。

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/misakay-server -listen=127.0.0.1:8080 -agent-listen=AGENT_BIND_IP:8443 -state /var/lib/misakay/misakay-state.json -agent-tls-cert=/etc/misakay/tls/server.crt -agent-tls-key=/etc/misakay/tls/server.key -node-ca=/etc/misakay/tls/node-ca.crt
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable misakay-server
sudo systemctl restart misakay-server
sudo systemctl status misakay-server --no-pager
curl -fsS http://127.0.0.1:8080/ >/dev/null
```

从 Agent 所在网络分别验证 GitHub 下载和控制端 TLS：

```bash
curl -fsSIL --proto '=https' --proto-redir '=https' https://github.com/ShiraiKuroko2026/Misakay-Agent/releases/download/v0.1.0/misakay-agent-linux-amd64
curl -sS -o /dev/null -w '%{http_code}\n' https://agent.example.com:8443/api/v1/agent/enroll
```

第一条在重定向后应返回 `200`；第二条用 GET 探测，预期为 `405`（注册需要 POST）。若控制端使用私有 CA，只给第二条命令加 `--cacert /path/to/server-ca.crt`，不要使用 `-k`。详细日志可用 `sudo journalctl -u misakay-server -n 100 --no-pager` 查看。

### 4. 配置 Web 管理入口

在同机的 HTTPS 反向代理中，把 `panel.example.com` 的所有路径转发到 `http://127.0.0.1:8080`，保留 `Authorization` 请求头，不要缓存 `/api/`。例如，已有 Caddy 且域名解析到服务器时，可使用：

```caddyfile
panel.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

也可用 Nginx 等提供 HTTPS；请勿把 Agent 域名或端口加入此 Web 代理。打开 `https://panel.example.com`，以 `server.env` 中的管理员 Token 登录。请妥善保存 Token，不要放入命令行参数、URL 或公开日志。

### 5. 让 Agent 入组并验证转发

1. 在 **节点组** 新建并保存一个空组，再点 **生成安装脚本**。脚本内包含注册密钥，只发给对应节点的操作人员。
2. 在目标 Linux 节点上准备 `curl`、`ca-certificates`，然后把脚本保存成权限为 `0600` 的本地文件，例如 `install-misakay-agent.sh`，以 root 执行 `sudo sh ./install-misakay-agent.sh`。节点会自动入组、上报信息并领取配置，不需要手填节点 IP。
3. 在 **转发规则** 新增规则，选择入口组、TCP 或 UDP、监听端口和目标 `主机:端口`。可直接出站，也可先在 **预设线路** 建立中继／出口线路。目标使用 IPv6 时用 `[地址]:端口`。
4. 放行入口 Agent 上的业务端口及对应协议；有线路时，从每个上一跳放行到下一跳 Agent 的 TCP `9443`。平台用注册连接的来源 IP 作为 Agent 的互联地址，NAT 后要确认上一跳确实能访问该地址。安装脚本不会修改防火墙。
5. 在管理台确认节点在线、规则版本已应用且无上报错误，再用实际客户端从外部连入口地址。直连时由入口 Agent 连接目标；多跳时由最后一跳连接目标。

### 排障与升级

| 现象 | 检查 |
| --- | --- |
| 生成脚本提示未启用自动入组 | 核对 `MISAKAY_PUBLIC_URL` 和 `MISAKAY_NODE_CA_KEY`；私钥必须匹配 `node-ca.crt`。修改配置后重启控制端。 |
| GitHub 下载失败 | 从 Agent 网络检查 GitHub 与其下载域名的连通性、系统 CA 及 Release 文件是否存在。校验失败时不要继续安装。 |
| 下载成功但入组失败 | 检查 `MISAKAY_PUBLIC_URL` 与证书 SAN、控制端 CA 信任、端口及入组脚本有效期。不要用 Web 管理域名代替 Agent 地址。 |
| Agent 在线但业务端口不通 | 查看已应用版本及上报错误；在入口 Agent 用 `sudo ss -lntup` 核对端口、协议和绑定地址，再检查防火墙与实际出站节点到目标的连通性。私网／回环目标默认不允许，仅在受信场景给实际出站 Agent 显式设置 `-allow-private-targets`。 |
| 老 Agent 绑定 `127.0.0.1` | 用 `sudo systemctl cat misakay-agent` 核对启动参数。可用新版脚本更新，或以 drop-in 保留原参数并加入 `-bind=0.0.0.0` 或指定入口 IP，之后 `daemon-reload`、重启 Agent，再从外部验证。 |

升级前备份 `/var/lib/misakay/misakay-state.json`、`/etc/misakay/server.env`、证书及 systemd overrides。不要丢弃 Agent 的 `/var/lib/misakay-agent/identity.json`。从旧版单 HTTPS 升级时，控制端二进制和 unit 参数一起更新；尽量让新 `-agent-listen` 继续服务原来的 Agent HTTPS 地址，不要把 Agent 指向 Web 的 `8080`。更新程序和 unit 后重新加载 systemd、重启服务，再验证 Web 登录、Agent 心跳与真实业务流量。
