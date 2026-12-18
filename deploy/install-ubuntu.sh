#!/usr/bin/env bash
# Ubuntu with systemd. Run from the extracted NetBridge-Ubuntu package.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
die() { printf '安装未完成，%s\n' "$*" >&2; exit 1; }

allow_create=0
if [[ $# == 1 && $1 == --allow-create ]]; then
    allow_create=1
    shift
fi
[[ $# == 0 || ( $# == 1 && $1 == --check ) ]] || die "用法：sudo bash $0 [--check | --allow-create]"
[[ $EUID == 0 ]] || die "请用 sudo bash $0 运行。"
[[ -d /run/systemd/system ]] || die "需要使用 systemd 的 Ubuntu 服务器。"
case $(uname -m) in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) die "不支持当前处理器 $(uname -m)。" ;;
esac
for cmd in systemctl flock ss python3 cmp; do
    command -v "$cmd" >/dev/null || die "找不到 $cmd，请检查 systemd、util-linux、iproute2、python3 和 diffutils。"
done
if [[ $# == 0 ]]; then
    exec 9>/run/netbridge-install.lock
    flock -n 9 || die "已有安装程序正在运行。"
fi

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
if [[ $# != 0 ]]; then
    echo '只读检查，不会安装或重启服务。'
    systemctl show "$service" -p ActiveState -p SubState -p FragmentPath -p DropInPaths
    if [[ -s $identity ]]; then
        echo "默认目录已有身份文件。"
    else
        echo "默认目录缺少身份文件或文件为空。"
    fi
    pid=$(systemctl show "$service" -p MainPID --value)
    if [[ $pid -gt 0 ]]; then
        if cmp -s "$binary" "/proc/$pid/exe"; then
            echo '当前运行的程序与安装包一致，无需更换程序。'
        else
            echo '未能确认正在运行的程序与安装包一致，请核对服务的启动路径和版本。'
        fi
    fi
fi
[[ -z $overrides && ( -z $fragment || $fragment == "$unit" ) && ! -L $unit ]] ||
    die "同名服务来自其他位置、软链接或附加配置。已保留原配置，请核对服务来源。"
if [[ -e $unit ]]; then
    # Preserve order, duplicate directives, sections and inline values. Never print
    # directive values: a locally maintained unit may contain a network password.
    python3 - "$unit" "$src/$service" <<'PY'
import re
import sys
from pathlib import Path

def settings(path):
    try:
        data = Path(path).read_bytes().replace(b'\r\n', b'\n')
    except OSError:
        sys.exit(f"无法读取 {path}，请检查文件类型和权限。未改动原服务。")
    if b'\0' in data or b'\r' in data:
        sys.exit(f"{path} 的格式异常，无法安全比较。未改动原服务。")
    result = []
    for n, raw in enumerate(data.split(b'\n'), 1):
        line = raw.strip(b' \t')
        if not line or line.startswith((b'#', b';')):
            continue
        if line.endswith(b'\\'):
            sys.exit(f"{path} 第 {n} 行包含续行，需手动核对。未改动原服务。")
        result.append((n, line))
    return result

actual, expected = map(settings, sys.argv[1:])
for i, (n, line) in enumerate(actual):
    if i < len(expected) and line == expected[i][1]:
        continue
    match = re.match(rb'([A-Za-z][A-Za-z0-9]*)\s*=', line)
    key = match[1].decode() if match else "配置段或格式"
    hint = "请核对程序路径、端口和 -data 数据目录。" if key == "ExecStart" else ""
    sys.exit(f"已暂停安装。现有服务第 {n} 行（{key}）与安装包不同。{hint}未覆盖配置或重启服务。")
if len(actual) < len(expected):
    sys.exit(f"已暂停安装。现有服务缺少安装包第 {expected[len(actual)][0]} 行起的配置。未改动原服务。")
print("原服务配置与安装包一致，将保留原文件。")
PY
fi
if [[ ! -e $identity ]]; then
    for file in /root/.netbridge-server/identity.json /home/*/.netbridge-server/identity.json \
                "$PWD/netbridge-data/identity.json" /opt/netbridge/netbridge-data/identity.json; do
        [[ ! -e $file ]] || die "发现原服务器身份 $file，请先确认原来的数据目录。"
    done
    [[ ! -e $unit || -s $envfile ]] || die "已有服务但缺少 $identity，请检查数据目录并恢复备份。"
elif [[ ! -f $identity || ! -s $identity ]]; then
    die "身份文件 $identity 异常，请检查原数据目录和备份。"
fi
if [[ $# != 0 ]]; then
    echo "服务配置检查通过，未执行安装。"
    exit 0
fi

# Check both protocols before creating a new network. Only allow our own sockets.
pid=$(systemctl show "$service" -p MainPID --value)
listeners=$(ss -H -4 -lnptu '( sport = :8756 or sport = :8757 )')
while IFS= read -r socket; do
    [[ -z $socket || ( $pid -gt 0 && $socket == *"pid=$pid,"* ) ]] ||
        die "端口 8756 或 8757 已被其他进程占用。请运行 sudo ss -lnptu 查看。"
done <<< "$listeners"

password=''
changed=0
if (( allow_create )); then
    echo '将开放独立建网。能访问服务器的用户都可创建自己的网络并使用中继带宽。'
    if [[ -e $envfile || -L $envfile ]]; then
        [[ -f $envfile && ! -L $envfile ]] &&
            cmp -s "$envfile" <(printf 'NETBRIDGE_ALLOW_CREATE=1\n') ||
            die "已有自定义 $envfile，请保留其内容并手动设置 NETBRIDGE_ALLOW_CREATE=1，再不带参数安装并重启服务。"
    fi
fi
if [[ ! -e $identity && ! -e $envfile ]]; then
    password=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
    (umask 077; set -C; printf 'NETBRIDGE_PASSWORD=%s\n' "$password" > "$envfile")
    printf '首次安装，请立即保存网络口令，成功后不再显示。\n网络口令  %s\n' "$password"
fi
if (( allow_create )) && [[ ! -e $envfile || -n $password ]]; then
    (umask 077; printf 'NETBRIDGE_ALLOW_CREATE=1\n' >> "$envfile")
    changed=1
fi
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
            if (( allow_create )); then
                printf 'NETBRIDGE_ALLOW_CREATE=1\n' > "$envfile"
            else
                rm -- "$envfile"
            fi
        else
            echo '已沿用原有网络口令。'
        fi
        printf 'NetBridge 已启动并设置开机自启，本机检查通过。\n服务器指纹 SHA-256  %s\n' "$pin"
        echo '请在云安全组和防火墙放行 TCP 8756 和 UDP 8756。'
        if [[ -f $envfile ]] && grep -qx 'NETBRIDGE_ALLOW_CREATE=1' "$envfile"; then
            echo '客户端 A 填写服务器地址并勾选「创建独立网络」，B 填写相同地址和 A 生成的邀请码。'
        else
            echo '客户端填写本机的公网 IP 和原网络口令。'
        fi
        exit 0
    fi
    sleep 0.4
done
die "本机检查未通过，请运行 sudo journalctl -u netbridge-server -n 30 --no-pager 查看原因。"
