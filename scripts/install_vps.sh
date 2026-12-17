#!/usr/bin/env bash
set -euo pipefail

# 一键安装 / 更新 Multi-Channel VPN 节点端（不依赖整库 git clone）
# 用法:
#   首次安装（在解压后的 wg-wss-proxy mini 包目录内执行）:
#     bash install_vps.sh --domain your-domain.com
#   升级:
#     bash install_vps.sh --update [--tar-url https://.../wg-wss-proxy-mini.tar.gz]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="/usr/local/src/wg-wss-proxy"
PROXY_BIN="/usr/local/bin/wg-wss-proxy"
ENV_FILE="/etc/wg-wss-proxy/env"
DOMAIN=""
CLIENT_TOKEN=""
ADMIN_TOKEN=""
WG_PORT="10808"
LISTEN_PORTS=":443,:10810"
TAR_URL=""
CF_TOKEN=""
CF_ZONES=""
CF_NAME=""
CF_IPV4=""
CF_IPV6=""
UPDATE_ONLY=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --token) CLIENT_TOKEN="$2"; shift 2 ;;
    --admin-token) ADMIN_TOKEN="$2"; shift 2 ;;
    --wg-port) WG_PORT="$2"; shift 2 ;;
    --listen) LISTEN_PORTS="$2"; shift 2 ;;
    --tar-url) TAR_URL="$2"; shift 2 ;;
    --cf-token) CF_TOKEN="$2"; shift 2 ;;
    --zone) CF_ZONES="$2"; shift 2 ;;
    --name) CF_NAME="$2"; shift 2 ;;
    --ipv4) CF_IPV4="$2"; shift 2 ;;
    --ipv6) CF_IPV6="$2"; shift 2 ;;
    --update) UPDATE_ONLY=true; shift ;;
    *) echo "Unknown arg: $1"; exit 1 ;;
  esac
done

install_go_if_needed() {
  if command -v go >/dev/null 2>&1; then
    local ver
    ver=$(go version | awk '{print $3}' | sed 's/go//')
    if [[ "$(printf '%s\n' "1.22" "$ver" | sort -V | head -n1)" == "1.22" ]]; then
      return 0
    fi
  fi
  echo "==> 安装 Go 1.22..."
  local arch="amd64"
  [[ "$(uname -m)" == "aarch64" ]] && arch="arm64"
  curl -fsSL "https://go.dev/dl/go1.22.8.linux-${arch}.tar.gz" -o /tmp/go.tgz
  rm -rf /usr/local/go && tar -C /usr/local -xzf /tmp/go.tgz && rm -f /tmp/go.tgz
  export PATH="/usr/local/go/bin:$PATH"
}

sync_mini_src() {
  if [[ -n "$TAR_URL" ]]; then
    local tmp
    tmp=$(mktemp -d)
    curl -fsSL "$TAR_URL" -o "${tmp}/mini.tar.gz"
    tar -xzf "${tmp}/mini.tar.gz" -C "$tmp"
    rm -rf "$SRC_DIR"
    mkdir -p "$(dirname "$SRC_DIR")"
    cp -a "${tmp}/wg-wss-proxy" "$SRC_DIR"
    rm -rf "$tmp"
    return 0
  fi

  local local_src=""
  if [[ -f "${SCRIPT_DIR}/go.mod" ]]; then
    local_src="$SCRIPT_DIR"
  elif [[ -f "${SCRIPT_DIR}/wg-wss-proxy/go.mod" ]]; then
    local_src="${SCRIPT_DIR}/wg-wss-proxy"
  fi
  if [[ -n "$local_src" && "$local_src" != "$SRC_DIR" ]]; then
    rm -rf "$SRC_DIR"
    mkdir -p "$(dirname "$SRC_DIR")"
    cp -a "$local_src" "$SRC_DIR"
  fi
}

build_proxy() {
  export PATH="/usr/local/go/bin:$PATH"
  echo "==> 编译 wg-wss-proxy..."
  cd "$SRC_DIR"
  go mod tidy
  go build -ldflags="-s -w" -o "${PROXY_BIN}.new" .
  mv "${PROXY_BIN}.new" "$PROXY_BIN"
  chmod +x "$PROXY_BIN"
}

if [[ "$UPDATE_ONLY" == true ]]; then
  install_go_if_needed
  sync_mini_src
  build_proxy
  systemctl restart wg-wss-proxy
  echo "==> 更新完成"
  exit 0
fi

if [[ -z "$DOMAIN" && ( -z "$CF_ZONES" || -z "$CF_NAME" ) ]]; then
  echo "请传入 --domain，或同时传入 --zone 和 --name（例如: --zone a.com,b.com --name hk1 --cf-token xxx）"
  exit 1
fi

echo "==> 安装基础依赖..."
if command -v apt-get >/dev/null 2>&1; then
  apt-get update -qq
  apt-get install -y -qq wireguard-tools curl ca-certificates openssl iproute2 iptables
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y -q wireguard-tools curl ca-certificates openssl iproute iptables
elif command -v yum >/dev/null 2>&1; then
  yum install -y -q wireguard-tools curl ca-certificates openssl iproute iptables
elif command -v apk >/dev/null 2>&1; then
  apk add --no-cache wireguard-tools curl ca-certificates openssl iproute2 iptables bash
else
  echo "警告：未识别包管理器，请确保已安装 wireguard-tools、curl、openssl、iproute2、iptables"
fi

install_go_if_needed
sync_mini_src

echo "==> 配置内核转发与 BBR..."
cat > /etc/sysctl.d/99-multivpn.conf << 'EOF'
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
sysctl --system >/dev/null

PUB_IF=$(ip route show default | awk '/default/ {print $5; exit}')
PUB_IF=${PUB_IF:-eth0}

if [[ ! -f /etc/wireguard/wg0.conf ]]; then
  echo "==> 初始化 WireGuard wg0 (端口 ${WG_PORT})..."
  umask 077
  WG_PRIV=$(wg genkey)
  cat > /etc/wireguard/wg0.conf << EOF
[Interface]
PrivateKey = ${WG_PRIV}
Address = 10.172.96.1/24, fd00:10:172:96::1/64
ListenPort = ${WG_PORT}
PostUp = iptables -t nat -A POSTROUTING -s 10.172.96.0/24 -o ${PUB_IF} -j MASQUERADE; ip6tables -t nat -A POSTROUTING -s fd00:10:172:96::/64 -o ${PUB_IF} -j MASQUERADE
PostDown = iptables -t nat -D POSTROUTING -s 10.172.96.0/24 -o ${PUB_IF} -j MASQUERADE; ip6tables -t nat -D POSTROUTING -s fd00:10:172:96::/64 -o ${PUB_IF} -j MASQUERADE
EOF
fi

systemctl enable --now wg-quick@wg0
WG_PUB=$(wg show wg0 public-key)

echo "==> 配置防火墙放行..."
if command -v ufw >/dev/null 2>&1; then
  [[ -f /etc/default/ufw ]] && sed -i 's/^DEFAULT_FORWARD_POLICY=.*/DEFAULT_FORWARD_POLICY="ACCEPT"/' /etc/default/ufw
  ufw allow 22/tcp >/dev/null || true
  ufw allow 80/tcp >/dev/null
  ufw allow 443/tcp >/dev/null
  ufw allow 443/udp >/dev/null
  ufw allow 10810/tcp >/dev/null
  ufw allow 10810/udp >/dev/null
  ufw allow 10811/udp >/dev/null
  ufw allow "${WG_PORT}/udp" >/dev/null
  ufw --force enable >/dev/null
elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
  for p in 80/tcp 443/tcp 443/udp 10810/tcp 10810/udp 10811/udp "${WG_PORT}/udp"; do
    firewall-cmd --permanent --add-port="$p" >/dev/null || true
  done
  firewall-cmd --reload >/dev/null || true
else
  echo "未检测到 ufw/firewalld，跳过本机防火墙规则（请确保云安全组放行 80/tcp, 443/tcp+udp, 10810/tcp+udp, 10811/udp, ${WG_PORT}/udp）"
fi

if systemctl is-active --quiet caddy; then
  systemctl stop caddy && systemctl disable caddy
fi

build_proxy

mkdir -p /etc/wg-wss-proxy /var/lib/wg-wss-proxy
if [[ -f "$ENV_FILE" ]]; then
  # shellcheck disable=SC1090
  source "$ENV_FILE"
fi
CLIENT_TOKEN=${CLIENT_TOKEN:-${PROXY_TOKEN:-$(openssl rand -hex 16)}}
CF_TOKEN=${CF_TOKEN:-${CF_API_TOKEN:-}}
CF_ZONES=${CF_ZONES:-}
CF_NAME=${CF_NAME:-}
CF_IPV4=${CF_IPV4:-}
CF_IPV6=${CF_IPV6:-}
ADMIN_TOKEN=${ADMIN_TOKEN:-${PROXY_ADMIN_TOKEN:-$(openssl rand -hex 24)}}

cat > "$ENV_FILE" << EOF
PROXY_DOMAIN=${DOMAIN}
PROXY_LISTEN=${LISTEN_PORTS}
PROXY_WG_TARGET=127.0.0.1:${WG_PORT}
PROXY_TOKEN=${CLIENT_TOKEN}
PROXY_ADMIN_TOKEN=${ADMIN_TOKEN}
CF_API_TOKEN=${CF_TOKEN}
CF_ZONES=${CF_ZONES}
CF_NAME=${CF_NAME}
CF_IPV4=${CF_IPV4}
CF_IPV6=${CF_IPV6}
EOF
chmod 600 "$ENV_FILE"

cat > /etc/systemd/system/wg-wss-proxy.service << EOF
[Unit]
Description=Multi-Channel VPN Unified Proxy & WG Manager
After=network-online.target wg-quick@wg0.service
Wants=network-online.target

[Service]
EnvironmentFile=${ENV_FILE}
ExecStart=${PROXY_BIN} -listen \${PROXY_LISTEN} -http :80 -domain \${PROXY_DOMAIN} -wg \${PROXY_WG_TARGET} -kcp-listen :10811 -token \${PROXY_TOKEN} -admin-token \${PROXY_ADMIN_TOKEN} -src-dir ${SRC_DIR}
Restart=always
RestartSec=2
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now wg-wss-proxy
systemctl restart wg-wss-proxy

echo ""
echo "=========================================================="
echo "安装完成！请将以下节点配置写入 KV (node_list_v1)："
echo "----------------------------------------------------------"
cat << JSON
{
  "id": "node_01",
  "name": "VPS Node (${DOMAIN})",
  "wg_endpoints": ["<VPS_IPv4>:${WG_PORT}", "[<VPS_IPv6>]:${WG_PORT}"],
  "wg_pubkey": "${WG_PUB}",
  "h2_fallback": "https://${DOMAIN%%,*}",
  "auth_token": "${CLIENT_TOKEN}",
  "admin_url": "https://${DOMAIN%%,*}",
  "admin_token": "${ADMIN_TOKEN}",
  "priority": 100,
  "weight": 100
}
JSON
echo "=========================================================="
