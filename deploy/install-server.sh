#!/bin/sh
set -eu
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }
usage() { printf '用法：sudo sh deploy/install-server.sh <Agent 访问域名或 IPv4> <Agent 监听 IPv4>\n'; }
if [ "${1:-}" = --help ]; then usage; exit 0; fi
if [ "$#" -ne 2 ]; then usage >&2; exit 1; fi
[ "$(id -u)" -eq 0 ] || fail '请使用 sudo 执行安装。'
[ "$(uname -s)" = Linux ] && [ -d /run/systemd/system ] || fail '需要在运行 systemd 的 Linux 主机上安装。'
for tool in systemctl openssl curl getent useradd install mktemp grep sed; do
    command -v "$tool" >/dev/null || fail "缺少命令：$tool"
done
case $(uname -m) in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) fail '控制端安装包仅支持 Linux amd64 和 arm64。' ;;
esac

host=$1
bind=$2
ipv4() {
    octet='(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])'
    printf '%s' "$1" | LC_ALL=C grep -Eq "^($octet\.){3}$octet$"
}
case "$host" in ''|*[!a-zA-Z0-9.-]*) fail 'Agent 访问地址只能填写域名或 IPv4，不带端口。' ;; esac
case "$bind" in ''|*[!0-9.]*) fail 'Agent 监听地址必须是本机 IPv4。' ;; esac
ipv4 "$bind" || fail 'Agent 监听地址必须是本机 IPv4。'
if ipv4 "$host"; then
    [ "$host" != 0.0.0.0 ] || fail 'Agent 访问地址不能是 0.0.0.0。'
    san="IP:$host"
else
    case "$host" in *[!0-9.]*) ;; *) fail 'Agent 访问 IPv4 无效。' ;; esac
    label='[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?'
    [ "${#host}" -le 253 ] && printf '%s' "$host" | LC_ALL=C grep -Eq "^$label(\.$label)*$" || fail 'Agent 访问域名无效。'
    san="DNS:$host"
fi

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
binary="$root/misakay-server-linux-$arch"
unit="$root/deploy/systemd/misakay-server.service"
[ -s "$binary" ] && [ -s "$unit" ] || fail '请解压对应架构的完整安装包，在解压目录执行脚本。'
for path in /etc/misakay /var/lib/misakay /usr/local/bin/misakay-server /etc/systemd/system/misakay-server.service /etc/systemd/system/misakay-server.service.d; do
    if [ -e "$path" ] || [ -L "$path" ]; then fail "已存在 $path；请按 README 的升级说明操作，不要覆盖已有部署。"; fi
done
if systemctl cat misakay-server.service >/dev/null 2>&1; then fail '已存在控制端服务，请按升级说明操作。'; fi

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
openssl req -x509 -newkey ed25519 -noenc -days 3650 -subj '/CN=Misakay Node CA' \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout "$work/node-ca.key" -out "$work/node-ca.crt"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 3650 \
    -subj '/CN=Misakay Agent HTTPS CA' -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout "$work/server-ca.key" -out "$work/server-ca.crt"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
    -subj '/CN=Misakay Agent HTTPS' -keyout "$work/server.key" -out "$work/server.csr"
printf '%s\n' "subjectAltName=$san" 'basicConstraints=critical,CA:FALSE' \
    'keyUsage=critical,digitalSignature' 'extendedKeyUsage=serverAuth' > "$work/server.ext"
openssl x509 -req -in "$work/server.csr" -CA "$work/server-ca.crt" -CAkey "$work/server-ca.key" \
    -CAcreateserial -days 825 -sha256 -extfile "$work/server.ext" -out "$work/server.crt"
start=$(sed -n "s/^ExecStart=\(.*\)-agent-listen=127\.0\.0\.1:8443/ExecStart=\1-agent-listen=$bind:8443/p" "$unit")
[ -n "$start" ] || fail '安装包内的 systemd 单元不匹配。'
token=$(openssl rand -hex 32)
printf '%s\n' "MISAKAY_ADMIN_TOKEN=$token" "MISAKAY_PUBLIC_URL=https://$host:8443" \
    'MISAKAY_NODE_CA_KEY=/etc/misakay/tls/node-ca.key' \
    'MISAKAY_SERVER_CA=/etc/misakay/tls/server-ca.crt' > "$work/server.env"

getent passwd misakay >/dev/null || useradd --system --user-group --no-create-home \
    --home-dir /var/lib/misakay --shell /usr/sbin/nologin misakay
install -d -m 0750 -o root -g misakay /etc/misakay /etc/misakay/tls
install -d -m 0700 -o root -g root /etc/misakay/private
install -m 0600 -o root -g root "$work/server-ca.key" /etc/misakay/private/server-ca.key
install -m 0600 -o root -g root "$work/server.env" /etc/misakay/server.env
for file in node-ca.crt node-ca.key server-ca.crt server.crt server.key; do
    install -m 0640 -o root -g misakay "$work/$file" /etc/misakay/tls/
done
install -m 0755 -o root -g root "$binary" /usr/local/bin/misakay-server
install -m 0644 "$unit" /etc/systemd/system/misakay-server.service
install -d -m 0755 /etc/systemd/system/misakay-server.service.d
{
    printf '[Service]\nExecStart=\n'
    printf '%s\n' "$start"
} > "$work/listen.conf"
install -m 0644 "$work/listen.conf" /etc/systemd/system/misakay-server.service.d/listen.conf
systemctl daemon-reload
systemctl enable --now misakay-server
curl -q --noproxy '*' --fail --silent --show-error --retry 5 --retry-connrefused --max-time 5 \
    http://127.0.0.1:8080/ >/dev/null || fail 'Web 未就绪，请查看 journalctl -u misakay-server。'
printf '控制端已启动。\nWeb： http://127.0.0.1:8080/（仅本机，请配置 HTTPS 反向代理或使用 SSH 隧道）\nAgent： https://%s:8443\n管理员 Token：sudoedit /etc/misakay/server.env\n' "$host"
