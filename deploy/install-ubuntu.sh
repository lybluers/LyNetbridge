#!/usr/bin/env bash
# Ubuntu with systemd. Run from the extracted NetBridge-Ubuntu package.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
die() { printf '安装未完成，%s\n' "$*" >&2; exit 1; }

[[ $EUID == 0 ]] || die "请用 sudo bash $0 运行。"
[[ -d /run/systemd/system ]] || die "需要使用 systemd 的 Ubuntu 服务器。"
case $(uname -m) in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) die "不支持当前处理器 $(uname -m)。" ;;
esac
for cmd in systemctl flock ss python3; do
    command -v "$cmd" >/dev/null || die "找不到 $cmd，请先安装 systemd、util-linux、iproute2 和 python3。"
done
exec 9>/run/netbridge-install.lock
flock -n 9 || die "已有安装程序正在运行。"

src=$(cd -- "$(dirname -- "$0")" && pwd)
binary="$src/netbridge-server-linux-$arch"
service=netbridge-server.service
unit=/etc/systemd/system/$service
target=/opt/netbridge/netbridge-server
identity=/var/lib/netbridge/identity.json
envfile=/etc/netbridge.env
[[ -s $binary && -s $src/$service ]] || die "安装包不完整，请解压整个 NetBridge-Ubuntu.tar.gz。"

# Do not replace local units, drop-ins or identities from another installation.
fragment=$(systemctl show "$service" -p FragmentPath --value)
overrides=$(systemctl show "$service" -p DropInPaths --value)
[[ -z $overrides && ( -z $fragment || $fragment == "$unit" ) && ! -L $unit ]] ||
    die "检测到自定义服务配置，请保留原配置并手动升级。"
if [[ -e $unit ]] && ! cmp -s <(tr -d '\r' < "$unit") "$src/$service"; then
    die "$unit 已被修改，请保留原配置并手动升级。"
fi
if [[ ! -e $identity ]]; then
    for file in /root/.netbridge-server/identity.json /home/*/.netbridge-server/identity.json \
                "$PWD/netbridge-data/identity.json" /opt/netbridge/netbridge-data/identity.json; do
        [[ ! -e $file ]] || die "发现原服务器身份 $file，请先确认原来的数据目录。"
    done
    [[ ! -e $unit || -s $envfile ]] || die "已有服务但缺少 $identity，请检查数据目录并恢复备份。"
fi

# Check both protocols before creating a new network. Only allow our own sockets.
pid=$(systemctl show "$service" -p MainPID --value)
listeners=$(ss -H -4 -lnptu '( sport = :8756 or sport = :8757 )')
while IFS= read -r socket; do
    [[ -z $socket || ( $pid -gt 0 && $socket == *"pid=$pid,"* ) ]] ||
        die "端口 8756 或 8757 已被其他进程占用。请运行 sudo ss -lnptu 查看。"
done <<< "$listeners"

password=''
if [[ ! -e $identity && ! -e $envfile ]]; then
    password=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
    (umask 077; set -C; printf 'NETBRIDGE_PASSWORD=%s\n' "$password" > "$envfile")
    printf '首次安装，请立即保存网络口令，成功后不再显示。\n网络口令  %s\n' "$password"
fi

changed=0
if ! cmp -s "$binary" "$target" || [[ ! -x $target ]]; then
    install -D -m 0755 "$binary" "$target.new"
    mv -fT "$target.new" "$target"
    changed=1
fi
if [[ ! -e $unit ]]; then
    install -m 0644 "$src/$service" "$unit"
    changed=1
fi
systemctl daemon-reload
systemctl enable "$service"
if (( changed )); then
    systemctl restart "$service"
else
    systemctl start "$service"
fi

# Type=simple can report active before the Go process has bound its sockets.
ready() {
    local pid
    pid=$(systemctl show "$service" -p MainPID --value)
    [[ $pid -gt 0 ]] &&
        ss -H -4 -lntp 'sport = :8756' | grep -Fq "pid=$pid," &&
        ss -H -4 -lnup 'sport = :8756' | grep -Fq "pid=$pid," &&
        ss -H -4 -lntp 'sport = :8757' | grep -Fq "pid=$pid," &&
        python3 - <<'PY'
import http.client
c = http.client.HTTPConnection("127.0.0.1", 8757, timeout=2)
c.request("GET", "/healthz")
r = c.getresponse()
raise SystemExit(0 if r.status == 200 and r.read() == b"ok" else 1)
PY
}
for attempt in {1..30}; do
    if ready; then
        pin=$(python3 - "$identity" <<'PY'
import base64, hashlib, json, sys
with open(sys.argv[1], "rb") as f:
    print(hashlib.sha256(base64.b64decode(json.load(f)["Certificate"])).hexdigest())
PY
        )
        if [[ -n $password ]]; then
            rm -- "$envfile"
        else
            echo '已沿用原有网络口令。'
        fi
        printf 'NetBridge 已启动并设置开机自启，本机检查通过。\n服务器指纹 SHA-256  %s\n' "$pin"
        echo '请在云安全组和防火墙放行 TCP 8756 和 UDP 8756。客户端填写本机的公网 IP 和网络口令。'
        exit 0
    fi
    sleep 0.4
done
die "本机检查未通过，请运行 sudo journalctl -u netbridge-server -n 30 --no-pager 查看原因。"
