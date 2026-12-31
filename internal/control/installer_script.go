package control

import (
	"encoding/base64"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"regexp"
	"strings"
)

func (s *Server) agentDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, "GET, HEAD")
		return
	}
	if s.enrollment == nil || s.enrollment.agentDir == "" {
		writeError(w, http.StatusServiceUnavailable, "未配置 Agent 下载目录")
		return
	}
	arch := r.PathValue("arch")
	if arch == "" {
		// Also support literal mux routes: a download wildcard overlaps the
		// existing /agent/{id}/snapshot and /agent/{id}/status patterns.
		if suffix, ok := strings.CutPrefix(r.URL.Path, "/api/v1/agent/download/"); ok {
			arch = suffix
		}
	}
	switch arch {
	case "amd64", "arm64":
	default:
		writeError(w, http.StatusNotFound, "不支持的 Agent 架构")
		return
	}
	name := "misakay-agent-linux-" + arch
	root, err := os.OpenRoot(s.enrollment.agentDir)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "Agent 下载目录不可用")
		return
	}
	defer root.Close()
	unavailable := func(err error) {
		if err == nil || errors.Is(err, fs.ErrNotExist) {
			writeError(w, http.StatusNotFound, "Agent 二进制未发布")
		} else {
			writeError(w, http.StatusServiceUnavailable, "Agent 二进制暂不可用")
		}
	}
	// The release directory must be maintained by a trusted operator.
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() {
		unavailable(err)
		return
	}
	f, err := root.Open(name)
	if err != nil {
		unavailable(err)
		return
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		unavailable(err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	http.ServeContent(w, r, name, opened.ModTime(), f)
}

// The caller validates the origin. This additional allowlist makes it safe to
// interpolate into systemd's ExecStart, where shell quoting is not applicable.
var installerOrigin = regexp.MustCompile(`^https://[a-zA-Z0-9.\[\]:-]+/?$`)

// 更新 Release 版本时，须一并更新两种架构的校验值。
const (
	agentReleaseURL  = "https://github.com/ShiraiKuroko2026/Misakay-Agent/releases/download/v0.1.0"
	agentSHA256AMD64 = "872ddda34e09629f16b36b5c68ce4eebd362aa0c7477cfba0fd6b229183a8b61"
	agentSHA256ARM64 = "3c424dd5b5026d80d88f08aa1839b1b8af1f8b8047d50690e37aefa5ed409864"
)

func renderInstaller(origin, token string, serverCA []byte) string {
	if !installerOrigin.MatchString(origin) || strings.IndexByte(token, 0) >= 0 {
		return installerPreamble + "die 'Invalid installer settings'\n"
	}
	quote := func(value string) string {
		return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
	}
	return strings.NewReplacer(
		"@ORIGIN@", quote(strings.TrimSuffix(origin, "/")),
		"@RELEASE_URL@", quote(agentReleaseURL),
		"@SHA256_AMD64@", quote(agentSHA256AMD64),
		"@SHA256_ARM64@", quote(agentSHA256ARM64),
		"@SERVER_CA@", quote(base64.StdEncoding.EncodeToString(serverCA)),
		"@TOKEN@", quote(token),
	).Replace(installerPreamble + installerBody)
}

const installerPreamble = `#!/bin/sh
# This script contains a group enrollment token. Treat it as a secret.
set +x +v
set -eu
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

die() { printf '%s\n' "$*" >&2; exit 1; }
`

const installerBody = `
origin=@ORIGIN@
release_url=@RELEASE_URL@
ca_payload=@SERVER_CA@
service=misakay-agent
state=/var/lib/misakay-agent
identity=$state/identity.json
cache=$state/misakay-agent.json
bin=/usr/local/bin/misakay-agent
ca=/etc/misakay-agent/server-ca.pem
unit=/etc/systemd/system/misakay-agent.service

for cmd in id uname systemctl curl sha256sum flock mktemp install mv rm chmod cat getent useradd runuser; do
    command -v "$cmd" >/dev/null 2>&1 || die "Missing prerequisite: $cmd (Debian/Ubuntu: curl, ca-certificates, coreutils, libc-bin, passwd, util-linux, systemd)"
done
nologin=$(command -v nologin) || die 'Missing prerequisite: nologin (util-linux)'
if [ -n "$ca_payload" ]; then
    command -v base64 >/dev/null 2>&1 || die 'Missing prerequisite: base64 (coreutils)'
fi
[ "$(id -u)" = 0 ] || die 'Run this script as root.'
[ "$(uname -s)" = Linux ] || die 'This installer requires Linux.'
case "$(uname -m)" in
    x86_64|amd64) arch=amd64; digest=@SHA256_AMD64@ ;;
    aarch64|arm64) arch=arm64; digest=@SHA256_ARM64@ ;;
    *) die 'Unsupported architecture: expected amd64 or arm64.' ;;
esac
version=$(systemctl show --property=Version --value) || die 'A running systemd system manager is required.'
version=${version%%[!0-9]*}
[ "${version:-0}" -ge 240 ] || die 'systemd 240 or newer is required.'

# Serialize installs on this host. /run is managed by root.
exec 9>/run/misakay-agent-install.lock
flock -n 9 || die 'Another Misakay Agent installation is running.'
install -d -- /usr/local/bin
# Stage on the executable filesystem; /tmp may be mounted noexec.
work=$(mktemp -d /usr/local/bin/.misakay-agent.XXXXXXXXXX)
publish_tmp=
cleanup() {
    [ -z "$publish_tmp" ] || rm -f -- "$publish_tmp"
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# GitHub asset redirects must stay on HTTPS. The private control CA is only for enrollment.
unset CURL_CA_BUNDLE SSL_CERT_FILE SSL_CERT_DIR
status=$(curl -q --proto '=https' --proto-redir '=https' --location --max-redirs 5 \
    --globoff --fail --silent --show-error --connect-timeout 15 --max-time 180 \
    --output "$work/agent" --write-out '%{http_code}' \
    -- "$release_url/misakay-agent-linux-$arch") || die 'Agent download from GitHub Releases failed; check access to GitHub and its asset hosts.'
[ "$status" = 200 ] && [ -s "$work/agent" ] || die 'Expected a non-empty Agent binary with HTTP 200.'
printf '%s  %s\n' "$digest" "$work/agent" | sha256sum --check --status || die 'Agent binary SHA-256 mismatch.'

if ! getent passwd "$service" >/dev/null; then
    useradd --system --user-group --no-create-home --home-dir "$state" --shell "$nologin" "$service"
fi
account=$(getent passwd "$service") || die 'Agent service account not found.'
case "${account##*:}" in
    */nologin|*/false) ;;
    *) die 'Existing misakay-agent user must be a dedicated non-login account.' ;;
esac
[ "$(id -u "$service")" != 0 ] && [ "$(id -g "$service")" != 0 ] && \
    [ "$(id -gn "$service")" = "$service" ] || die 'Existing misakay-agent user has an unexpected UID or primary group.'
[ ! -L "$state" ] || die 'Agent state directory may not be a symbolic link.'
install -d -m 0700 -o "$service" -g "$service" -- "$state"

# Register as the service user using the staged release, before replacing the
# installed binary/unit or touching the running service. The CLI reuses a
# completed identity and retries a pending one with the same key.
chmod 0755 "$work/agent"
set --
unit_ca_arg=
if [ -n "$ca_payload" ]; then
    printf '%s' "$ca_payload" | base64 -d > "$work/server-ca.pem"
    chmod 0644 "$work/server-ca.pem"
    set -- -server-ca "$work/server-ca.pem"
    unit_ca_arg=" -server-ca=$ca"
fi
chmod 0711 "$work"
# printf is a shell builtin: the token only reaches the Agent over stdin.
printf '%s\n' @TOKEN@ | runuser -u "$service" -g "$service" -- "$work/agent" enroll \
    -server "$origin" -identity "$identity" "$@" 9>&- || die 'Agent enrollment failed; the service was not restarted.'

publish() {
    # Create beside the destination, then rename atomically on the same filesystem.
    publish_tmp=$(mktemp "${3}.XXXXXXXXXX")
    install -m "$1" -o root -g root -- "$2" "$publish_tmp"
    mv -fT -- "$publish_tmp" "$3"
    publish_tmp=
}
if [ -n "$ca_payload" ]; then
    install -d -m 0755 -o root -g root -- /etc/misakay-agent
    publish 0644 "$work/server-ca.pem" "$ca"
fi
cat > "$work/service" <<EOF
[Unit]
Description=Misakay Agent
Wants=network-online.target
After=network-online.target

[Service]
Type=exec
User=$service
Group=$service
StateDirectory=misakay-agent
StateDirectoryMode=0700
UMask=0077
ExecStart=$bin run -server=$origin -identity=$identity -cache=$cache -bind=0.0.0.0 -peer-listen=:9443$unit_ca_arg
Restart=on-failure
RestartSec=5s
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6

[Install]
WantedBy=multi-user.target
EOF
publish 0755 "$work/agent" "$bin"
publish 0644 "$work/service" "$unit"
systemctl daemon-reload
systemctl enable "$service.service"
systemctl restart "$service.service"
printf '%s\n' 'Misakay Agent service start requested. Firewall rules were not modified.'
`
