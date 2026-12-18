# NetBridge v2

**[下载 Windows x64 客户端安装程序](https://github.com/lybluers/LyNetbridge/releases/download/v2.1.0/NetBridge-Setup-v2.1.0-windows-amd64.exe)** · [校验文件](https://github.com/lybluers/LyNetbridge/releases/download/v2.1.0/NetBridge-Setup-v2.1.0-windows-amd64.exe.sha256) · [全部版本与其他平台](https://github.com/lybluers/LyNetbridge/releases)

v2.1 支持在同一台协调服务器上创建彼此隔离的网络。每台电脑获得一个虚拟 IPv4 地址，还可以通过对方电脑访问其局域网内的设备。客户端会自动发现并默认共享符合条件的直连私有网段。

### 用邀请码连接两台电脑

需要 v2.1 或更新的服务端和客户端，服务器需开启独立建网。已使用 v2.0 的设备可保留原配置，继续加入原口令网络。

1. **电脑 A** 填好服务器地址，勾选「创建独立网络」，核对共享范围，点「创建网络」。首次核对服务器指纹后会自动生成邀请码。如果已加入其他网络，先点「切换网络」。
2. **电脑 B** 填同一服务器地址，把 A 复制的邀请码粘贴到「邀请码或网络口令」，点「连接网络」并核对指纹。B 不要勾选「创建独立网络」，否则两台电脑会各自建网。
3. 双方看到对方在线后即可访问。下次启动自动重连。以后添加设备时，在任一已加入的电脑上点「邀请设备」。

邀请码 10 分钟内可兑换一次，重新生成会使本机上一条邀请码失效，服务器重启也会清除未使用的码。请只把邀请码发给可信的人。兑换完成后，即使随后本机建隧道失败，也需要新码。已加入设备保存长期网络凭据，邀请码失效不会踢掉设备。所有成员都可以继续邀请，目前没有单独移除某台设备的功能。若长期凭据泄露，请创建新网络并重新邀请可信设备。最后一台电脑退出前请先邀请其他设备，否则无法通过旧码找回网络。

| 位置 | 电脑所在网段 | 本地设备示例 | 在这台电脑上访问对端设备 |
| --- | --- | --- | --- |
| 办公室 A | `192.168.11.0/24` | `192.168.11.10` | 访问 `192.168.22.10` |
| 家中 B | `192.168.22.0/24` | `192.168.22.10` | 访问 `192.168.11.10` |

在 A 访问 B 的设备时，A 将目标网段的 IPv4 流量送入 WireGuard 隧道。B 将 IPv4 包转发给设备，并进行源地址转换（SNAT）。设备看到的来源是 B 的局域网地址，通常无需改网关或添加回程路由。反向访问同理。两台电脑都需要保持运行。

**两边网段相同也可以访问。** 本地设备仍用原 IP，对端设备使用本机客户端显示的访问 IP。无需更改路由器、网关或设备地址。自动共享会让持有口令的所有成员都能尝试访问这些设备。加入前请核对网段，取消不需要的共享。

### 两边都有 `192.168.1.10` 时怎么访问

1. 更新协调服务器和两端客户端，两台电脑加入同一网络，在各自的共享列表中确认已共享 `192.168.1.0/24`。
2. 找到「对端电脑」中的目标电脑，查看「真实网段 → 访问网段」。在该电脑下方的「设备真实 IP」框输入 `192.168.1.10`，点击「复制 IP」。
3. 把复制得到的 IP 填入浏览器、远程桌面或其他应用。服务的端口保持不变。例如访问 HTTP 设备时，把 `http://192.168.1.10:8080` 中的 IP 换成复制的地址。

| 从哪里访问 | 本地设备 | 对端电脑显示的网段映射（示例） | 访问对端设备 |
|---|---|---|---|
| A 电脑 | `192.168.1.10` | `192.168.1.0/24 → 172.30.8.0/24` | `172.30.8.10` |
| B 电脑 | `192.168.1.10` | `192.168.1.0/24 → 172.30.9.0/24` | `172.30.9.10` |

映射地址由访问端分配，以本机显示为准。多台电脑共享同一网段时，每台可用的对端都有独立的访问网段。映射保留主机在网段内的偏移量，`/23`、`/26` 等也可直接用界面换算。访问安装了客户端的电脑本身，请用它的虚拟 IP。

客户端按网络、对端身份和真实网段保存映射。重连时优先复用，已有的本地地址、网关和路由优先。若映射地址被本机新路由占用，程序会重新选择。真实地址不再冲突时可恢复直接访问。停止共享或断开后，相应的临时路由会撤销。

## 1. 部署协调服务器

准备一台两端都能访问的 IPv4 主机。放行服务器的 **TCP 8756 和 UDP 8756**，云安全组、防火墙和端口映射都要覆盖这两种协议。换端口时用 `-port` 同时调整两种协议。只开放 TCP 无法完成 UDP 端点验证。

默认只启用原口令网络。首次启动时，由部署者用 `NETBRIDGE_PASSWORD` 设置强随机口令。这个口令没有自动过期时间。服务器在 `-data` 目录下创建 `identity.json`，保存证书、服务器私钥和口令验证值。请保护并备份该文件，重启时沿用同一目录。后续无需再设置口令环境变量，提供不同的值会导致启动失败。

独立网络需要服务端启动时加 `-allow-create` 或设置 `NETBRIDGE_ALLOW_CREATE=1`。每次启动均需保留这个设置。否则独立网络无法重连，原口令网络仍可用。开启后，任何能访问该服务的人都能创建自己的网络并占用服务器连接和中继带宽。不同网络分别分配虚拟地址、同步成员和路由、转发中继流量。同一服务器上的原口令网络仍然独立。网络凭据由服务器身份验证，丢失身份文件后无法恢复。

### Ubuntu 一键安装

在 Windows 的项目目录运行 `.\build.ps1 -UbuntuServer`，将生成的 **`build/NetBridge-Ubuntu.tar.gz`** 上传到服务器的登录用户主目录。一个压缩包同时包含 x86_64 和 ARM64 服务端。服务器需要 systemd、Python 3、iproute2 和 util-linux，无需安装 Go。

在 Ubuntu 的 SSH 终端执行以下命令。

```bash
cd ~
tar -xzf NetBridge-Ubuntu.tar.gz && sudo bash NetBridge-Ubuntu/install-ubuntu.sh
```

**若要开放独立建网**，使用 v2.1 以上安装包，在解压后执行 `sudo bash NetBridge-Ubuntu/install-ubuntu.sh --allow-create` 即可安装或升级并启用。脚本通过 `/etc/netbridge.env` 保存开关。若该文件包含其他自定义配置，保留原内容，手动添加 `NETBRIDGE_ALLOW_CREATE=1`，运行不带参数的安装命令并执行 `sudo systemctl restart netbridge-server`。以后邀请设备无需登录服务器。

- 首次安装请立即保存终端显示的**网络口令**和 **SHA-256 指纹**。两台客户端填写服务器公网 IPv4 地址和同一口令，首次连接核对指纹。请勿分享包含口令的截图。
- 安装程序会设置开机自启，并检查本机 TCP 和 UDP 监听及健康接口。还需要在云安全组和服务器防火墙中允许客户端访问 TCP 8756 和 UDP 8756。状态端口 8757 仅限服务器本机。
- 用相同命令升级会沿用 `/var/lib/netbridge/identity.json`。请备份这个文件。若之前手动运行过服务端，先确认原 `-data` 目录和服务配置，避免产生新的身份。已有自定义服务配置请按下文手动升级。
- 首次安装生成的口令暂存在仅 root 可读写的 `/etc/netbridge.env` 中，本机检查通过后自动移除。如果安装中断，该文件可能仍保留口令。原本就存在的环境文件由部署者自行管理。

**提示已有同名服务时**，请先保留原服务文件和数据目录。使用本仓库新版脚本可在解压目录执行 `sudo bash install-ubuntu.sh --check`，只检查服务来源、程序是否一致、默认身份文件和配置差异，不会重启服务或输出口令。v2.0.0 发布包自带的旧脚本不支持该参数，仍会尝试安装。使用旧包时请将新版脚本另存为 `install-check.sh` 放到二进制文件旁，再运行 `sudo bash install-check.sh --check`。

新版脚本允许注释、空行和换行格式不同，保留原始服务文件。运行中的程序与安装包一致时，无需重装。如果提示 `ExecStart` 不同，请先在服务器上核对实际程序路径、端口和 `-data` 数据目录。不要将包含口令的服务配置、环境文件或身份文件发给别人。

检查运行状态用 `sudo systemctl status netbridge-server --no-pager`，查看最近日志用 `sudo journalctl -u netbridge-server -n 30 --no-pager`。以下前台运行和手动安装是其他部署方式，选择其中一种即可。

### Linux 前台运行

在项目根目录执行，以下示例使用 Bash。子 Shell 结束后，口令不会留在父 Shell 的环境变量中。

```bash
chmod +x build/netbridge-server-linux-amd64
(
  read -rsp '设置网络口令 ' NETBRIDGE_PASSWORD
  echo
  export NETBRIDGE_PASSWORD
  exec ./build/netbridge-server-linux-amd64 -data "$HOME/.netbridge-server"
)
```

记录启动日志中的 `SHA256` 指纹。按 Ctrl+C 停止后，重启只需执行下面的命令。

```bash
./build/netbridge-server-linux-amd64 -data "$HOME/.netbridge-server"
```

### Linux 系统服务

如果希望开机启动，可直接使用 [systemd 单元](deploy/netbridge-server.service)。该单元使用独立的数据目录 `/var/lib/netbridge`。全新部署时先在 `/etc/netbridge.env` 写入一行 `NETBRIDGE_PASSWORD=你的随机口令`，文件只允许 root 读写。若已用其他目录初始化，请先保留原服务器身份，避免无意间创建第二套证书。

```bash
sudo install -D -m 0755 build/netbridge-server-linux-amd64 /opt/netbridge/netbridge-server
sudo install -m 0644 deploy/netbridge-server.service /etc/systemd/system/
sudo touch /etc/netbridge.env
sudo chmod 600 /etc/netbridge.env
sudoedit /etc/netbridge.env
sudo systemctl daemon-reload
sudo systemctl enable --now netbridge-server
sudo journalctl -u netbridge-server -n 30
```

看到服务器启动和指纹日志后，可以用 `sudoedit /etc/netbridge.env` 移除口令行。请勿同时运行占用相同端口的前台实例和系统服务。

### Windows 前台运行

在项目根目录打开 PowerShell，首次运行时输入口令。

```powershell
$data = Join-Path $env:LOCALAPPDATA 'NetBridgeServer'
$secret = Read-Host '设置网络口令' -AsSecureString
try {
    $env:NETBRIDGE_PASSWORD = [Net.NetworkCredential]::new('', $secret).Password
    .\build\netbridge-server.exe -data $data
} finally {
    Remove-Item Env:NETBRIDGE_PASSWORD -ErrorAction SilentlyContinue
    $secret.Dispose()
}
```

后续直接运行 `.\build\netbridge-server.exe -data "$env:LOCALAPPDATA\NetBridgeServer"`。

服务器本机可访问 [健康检查](http://127.0.0.1:8757/healthz) 和 [成员状态](http://127.0.0.1:8757/stats)。状态接口没有登录认证，仅限回环地址，可用 `-status off` 关闭。不要将状态端口映射到公网。

## 2. 两台电脑分别连接

- **Windows x64 安装版** 双击 EXE，按中文向导安装，再从桌面或开始菜单打开 NetBridge。已使用免安装版的用户请先退出旧客户端。安装包内含网络驱动文件，无需手动解压。v2.1.0 安装程序未做代码签名，Windows 可能显示“未知发布者”。可从系统的「已安装的应用」中卸载，原有网络配置和本机身份会保留。
- **Windows x64 免安装版** 完整解压 ZIP，保持 `wintun.dll`、`windivert/` 文件夹和客户端同级，双击 **`build/netbridge.exe`**。`netbridge-server.exe` 是命令行服务端，客户端电脑无需启动它。
- 两个 Windows 版本都使用图形界面。允许 Windows 请求的管理员权限后，可在窗口底部展开运行日志。最小化可保持连接，关闭内嵌窗口会断开并退出。
- **Linux amd64** 需要可用的 `/dev/net/tun`、`iptables`、可写的接口转发配置和网络管理权限。运行 `chmod +x build/netbridge-linux-amd64`，再运行 `sudo ./build/netbridge-linux-amd64 -no-window`。
- **本机控制台** 默认地址为 [http://127.0.0.1:47210](http://127.0.0.1:47210)。可用 `-browser` 在默认浏览器中打开，或用 `-no-window` 在后台运行。两种模式均可手动访问本机控制台，关闭浏览器标签页不会停止客户端。

1. 独立建网请按[邀请码步骤](#用邀请码连接两台电脑)操作。加入原口令网络时，两台电脑填写相同的服务器地址和服务器初始化时设置的口令。若口令恰好以 `NB-` 开头，勾选「这是原网络口令」。地址支持 IPv4 或可解析到 IPv4 的域名，默认端口 8756 可省略，自定义端口写作 `host:port`。
2. 查看自动发现的本机网段。自建的 Hyper-V 虚拟交换机网段需手动勾选，默认交换机、WSL 和 Docker 网卡不会自动共享。自动模式会跟随活动接口变化，适合只接入可信网络的电脑。经常切换 Wi-Fi 时，建议手动选择允许共享的网段。取消所有共享后，仍可访问其他成员已共享的网段。
3. 点击「连接网络」。首次连接时，将显示的 SHA-256 指纹与从可信渠道取得的服务端启动日志逐字核对，完全一致才点击「一致，信任并继续」。如果提示口令错误，重新输入服务器的网络口令，注意空格和大小写。
4. 在「我的网络」看到「服务器已连接」和本机虚拟 IP 后，在「对端电脑」检查另一台电脑是否在线。还需分别确认隧道连通和设备服务可用。连接成功后，下次启动客户端会自动连接。

两台电脑在同一广播域时，也可以勾选「仅在同一局域网内连接，不使用服务器」。两端口令保持一致，允许 UDP 47211 广播和客户端之间的 UDP 通信。该模式依赖签名信标和两端时钟，没有服务器中继。口令不一致时会忽略对方信标，无法由服务器提示认证失败。

### 升级与配置

自动映射需要协调服务器和两端客户端都支持新版协议。先保留服务端数据目录并升级服务器，再分别升级两端客户端。已使用 v2 的电脑保留各自的配置目录即可。每台客户端只保留一个当前网络。

- **旧配置自动迁移**。打开「加入网络」即可看到预填的服务器地址及原有手动共享范围。有多条记录时优先显示曾启用的网络，也可以在地址框选择其他历史地址或填写新地址。旧版认证凭据无法直接复用，首次仍需输入一次口令、点击「连接网络」并核对指纹。成功后自动启用新网络，旧记录归档到 `config.json` 的 `archived`。节点密钥和名称保留，虚拟 IP 可能变化。取消确认或认证失败会保留原配置。
- **切换服务器**。在「我的网络」点击「切换网络」，填写新地址和口令，检查共享范围后点击「连接网络」。核对新服务器指纹，连接成功后替换当前网络。可点击「取消」返回原网络。若新隧道启动或保存失败，程序会尝试恢复之前运行的网络。
- **停用或退出**。点击「停用」可保留设置并暂停自动连接，点击「启用」即可恢复。「退出网络」会移除当前网络配置。
- 配置默认位于 Windows 的 `%LOCALAPPDATA%\NetBridge\config.json` 或 Linux 运行账户的 `~/.config/netbridge/config.json`。可用 `-config 目录` 指向其他位置。请勿复制同一份配置给两台电脑，文件包含节点私钥和可用于认证的派生凭据。
- Windows 默认模式下可直接关闭内嵌窗口。使用外部浏览器或后台模式时，先在界面点击「停用」以清理转发设置。Linux 可用 Ctrl+C 或 SIGTERM 停止。强制结束进程可能留下系统规则。

### Windows 已有 NAT 的电脑

Windows 客户端通过 Wintun 接入虚拟网络，在程序内完成共享网段的地址转换。已有的 WinNAT、网卡转发开关和防火墙规则均保持原样。只在连接期间添加虚拟网卡和不冲突的对端路由。升级时，请在两台电脑上退出旧客户端，再运行新版安装程序或完整解压免安装包，保留各自原有的配置目录。

开启共享时程序校验随包的 WinDivert DLL 和驱动文件，再按需加载 x64 驱动。TCP、UDP 各申请一段临时端口，过滤范围限于已选接口和网段发往本机保留端口的回包。ICMP 等无专用端口的协议使用接收副本，只把匹配会话的回复送入隧道。取消共享或断开后释放过滤句柄与端口，驱动可能保持加载到下次重启。详见 [WinDivert 官方说明](https://reqrypt.org/windivert-doc.html#installing) 及 Windows 包内的 `build/windivert/ORIGIN.md`。

设备端看到共享电脑的内网地址。TCP、UDP 和 ICMP Echo 支持双向发起，ICMP 差错根据引用的原始连接转回。对无端口的其他 IPv4 协议，同一目标和协议同时只能映射一个发起客户端。需要端到端校验原 IP 地址的协议可能无法穿过 NAT。访问共享电脑自身请使用它的虚拟 IP。

## 3. 验证双向设备访问

先在每台电脑本地确认能访问各自的设备，再按表格中的地址交叉测试。下表示例使用不同网段和 TCP 80。如果存在映射，用本机显示的访问网段和访问 IP 替换表中的对端地址，并使用设备实际开放的端口。

| 操作 | 电脑 A | 电脑 B |
| --- | --- | --- |
| 验证隧道 | `ping <B的虚拟IP>` | `ping <A的虚拟IP>` |
| 核对远端路由 | `192.168.22.0/24` | `192.168.11.0/24` |
| 验证设备 ICMP | `ping 192.168.22.10` | `ping 192.168.11.10` |
| Windows 验证 TCP | `Test-NetConnection 192.168.22.10 -Port 80` | `Test-NetConnection 192.168.11.10 -Port 80` |
| Linux 验证 HTTP | `curl --max-time 5 http://192.168.22.10/` | `curl --max-time 5 http://192.168.11.10/` |

若设备屏蔽 ICMP，请以实际业务的请求和响应作为判断依据。UDP 服务同样需要确认应用层回包。可在设备日志里核对来源 IP 是否属于与设备相连的那台电脑。关闭 A 的共享后，B 上对应路由应撤销，重新启用后应恢复。

## 常见限制与排查

连接失败时，界面会说明失败步骤和检查方法。需要排查系统错误时，展开提示下方的「技术详情」。技术详情和日志可能包含服务器地址、端口或本机路径，发给其他人前请先核对内容。

| 现象 | 检查项 |
| --- | --- |
| 连接超时，TCP 端口没有响应 | 此时尚未验证口令。先核对地址和端口，再检查服务端是否已启动，服务器防火墙和云安全组是否放行该 TCP 端口。默认端口为 8756。 |
| TCP 端口拒绝了连接 | 请确认 NetBridge 服务端正在监听填写的端口，核对自定义端口。 |
| 无法查到域名对应的地址 | 检查域名和本机 DNS，也可改用服务器的 IPv4 地址。 |
| 已连到端口，但无法建立加密连接 | 确认此端口提供 NetBridge 服务，核对客户端和服务端版本。 |
| 网络口令错误 | 重新输入服务端设置的网络口令，注意大小写和空格。已保存的网络可点「切换网络」更新口令。 |
| 邀请码无效、已使用或过期 | 确认两端使用同一台服务器，请已在线的电脑重新生成邀请码。 |
| 服务器未开启独立建网 | 确认服务端已升级到 v2.1，在服务器启用 `-allow-create` 或 `NETBRIDGE_ALLOW_CREATE=1`。 |
| 口令已通过，但无法建立 UDP 通信 | 检查服务端 UDP 端口、服务器防火墙、云安全组和端口转发。默认需要同时放行 TCP 和 UDP 8756，中继也需要 UDP。 |
| 服务器证书指纹变更 | 暂停连接，确认服务器数据目录、备份与证书更换原因。独立核实新身份后，可点击「切换网络」，填写已核实的地址和口令，核对新指纹。 |
| Windows 能连上对端但无法共享本地设备 | 确认“本机正在共享”有预期的网段。若提示驱动加载失败，请核对管理员权限和 `windivert/` 目录下的 `WinDivert.dll`、`WinDivert64.sys`。若系统策略禁止加载驱动，本机将暂停发布网段，仍可通过虚拟 IP 连接和使用对方共享的网段。无需删除现有 NAT。 |
| Linux 无法共享 | 检查 `/dev/net/tun`、`iptables`、`conntrack` 和 `MASQUERADE` 支持，以及写入 `/proc/sys/net/ipv4/conf/<接口>/forwarding` 的权限。容器内即使是 root 也可能缺少这些权限。 |
| 对端在线，但路由缺失 | 核对对端实际公布的网段。若显示「暂不可用」，检查三端版本和错误提示。与本地地址、静态路由、其他成员或连接端点冲突时，程序优先选取等大的空闲私有网段。空间不足或无法读取路由时会暂停相应访问，保护现有路由。虚拟地址池 `100.96.42.0/24` 与本地接口或已有路由重叠也会阻止启动。 |
| 路由存在，但应用搜不到设备 | 使用本机显示的访问 IP 和服务端口。应用若在响应中写死内网 IP 或跳转到原始 IP，客户端无法替换这些内容。检查设备、防火墙和应用的访问限制。广播、组播、DHCP 和 IPv6 不跨隧道。 |

系统按 IPv4 包转发，实际协议支持还受平台 NAT 和防火墙限制。共享范围限定为 RFC 1918 私有地址，最多 32 个网段，过滤回环、点对点和常见虚拟接口。自动识别不能判断某个网络是否敏感，请自行核对共享范围。未安装客户端的局域网设备不会自动获得到对方网段的路由。

控制连接使用 TLS 1.3 和证书指纹固定。客户端在本机以 Argon2id 派生认证凭据，通过已验证的 TLS 连接注册。服务器通过 UDP 挑战和 TLS 回传验证端点。客户端尝试 UDP 直连，无法直连时由服务器中继 WireGuard 密文。服务器可见节点名称、公钥、端点、虚拟地址和共享网段，请使用可信服务器。

## 构建与隔离测试

使用与 [go.mod](go.mod) 匹配的 Go 工具链，当前要求 Go 1.27.3 或更新版本。在 Windows PowerShell 中运行以下命令，也可以通过 `-GoExe` 指定 go.exe 完整路径。

```powershell
.\build.ps1
```

生成 Windows 安装版时，先完成上述构建，再安装 NSIS 3（已用 3.12 测试）并运行 `.\build-setup.ps1`。脚本会生成 `build/NetBridge-Setup-v<版本>-windows-amd64.exe` 和对应的 SHA-256 校验文件。可用 `-ClientDir` 指定包含客户端和驱动的目录，用 `-Version` 指定与客户端匹配的版本。该脚本不对 EXE 签名。

脚本输出 Windows 和 Linux 的 amd64 客户端、服务端及 Windows 所需的 `wintun.dll` 和 `windivert/` 到 `build/`，并运行本机 `go test -count=1 ./...`。Windows 客户端的构建参数包含 `-H=windowsgui`，服务端保持命令行模式。客户端 `-fake` 使用内存网络栈，不创建系统网卡，不能验证系统转发和 NAT。

Windows 运行 `python tests/windows_smoke.py`，Linux amd64 运行 `python3 tests/windows_smoke.py`。脚本使用临时配置和随机端口，启动本平台的一台服务端与最多四个模拟客户端，验证首次指纹确认、错误口令、单网络限制、双向握手、停用、退出、旧配置自动迁移、一次性邀请码、跨网络隔离和重启自动连接。Windows 还会检查客户端与服务端的可执行文件子系统类型。

源码目录下可运行 `npm exec --yes --ignore-scripts --package=jsdom@26.1.0 -- node --test tests/join_ui.js tests/access_ui.js` 检查加入、切换、地址换算、复制按钮和轮询刷新行为。若已安装兼容的 Chromium，Windows 构建后还可以运行 `npm exec --yes --ignore-scripts --package=playwright@1.61.1 -- node --test tests/join_browser.js` 验证实际页面与两个本地服务端的交互。可用环境变量 `CHROMIUM_EXECUTABLE_PATH` 指定浏览器路径。

在有独立测试权限的 Linux amd64 环境中，准备 Python 3、iproute2、iptables、curl、ping、sysctl、TUN 和网络命名空间支持。从项目根目录运行以下命令。

```bash
chmod +x build/netbridge-linux-amd64 build/netbridge-server-linux-amd64
sudo python3 tests/lan_linux.py
```

[隔离测试脚本](tests/lan_linux.py) 使用独立网络命名空间运行协调服务器、两个客户端和两台没有默认路由的测试设备。它检查自动发现、错误口令、双向 ICMP、TCP、UDP、两侧设备同 IP 时的身份及回包地址、设备看到的 SNAT 来源地址、保护已有路由、检测网卡地址变化、撤销与恢复共享、直连与中继回退、服务端重启重连、正常退出后的清理。该脚本覆盖 Linux 内核路径。

[跨网段探测脚本](tests/lan_probe.py) 用于隔离环境中的大包回传验证。以 B 侧设备为例，在设备运行 `python tests/lan_probe.py serve 192.168.22.10`，在 A 侧客户端运行 `python tests/lan_probe.py check 192.168.22.10 192.168.22.1`，最后一个参数是 B 侧客户端的内网地址。测试设备需要允许 Ping 和 TCP、UDP 9001。交换两端和地址即可验证反向访问，结束后按 Ctrl+C 停止测试服务。

本次测试的网络拓扑、设备回包及未验证项见 [v2 验证记录](docs/verification-v2.md)。
