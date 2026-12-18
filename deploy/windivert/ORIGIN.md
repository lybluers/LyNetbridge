# WinDivert 2.2.2-A · Windows x64

NetBridge 的 Windows 客户端使用 WinDivert 处理局域网转发。WinDivert 作者为 basil。上游提供 LGPLv3 和 GPLv2 两种许可，许可全文见本目录的 `LICENSE`。上游原版说明和版本历史分别见 `README` 和 `CHANGELOG`。

## 来源

2026-12-17 从 [WinDivert 官方发布页](https://github.com/basil00/WinDivert/releases/tag/v2.2.2) 获取 [WinDivert-2.2.2-A.zip](https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip)。本目录的两个二进制来自压缩包的 `x64/` 目录，与随附的三个上游文本文件一样，均未经修改。对应源代码可从 [v2.2.2 源码归档](https://github.com/basil00/WinDivert/archive/refs/tags/v2.2.2.zip) 获取。

| 文件 | SHA-256 |
| --- | --- |
| `WinDivert-2.2.2-A.zip` | `63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15` |
| `WinDivert.dll` | `c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2` |
| `WinDivert64.sys` | `8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2` |
| `LICENSE` | `14a0cb5214d536e4fdae6aa3f5696f981eeda106cd026e9794bba489ee79d628` |

## 校验

本机使用 `Get-AuthenticodeSignature` 验证驱动 `WinDivert64.sys`，结果为 `Valid`，签名者为成都密思听科技有限公司，证书指纹为 `043589F75FCE2795E7F2CC3E526D46784D5DDAB3`。[上游下载说明](https://www.reqrypt.org/windivert.html) 列出了协助签名的厂商。上游 `WinDivert.dll` 本身没有 Authenticode 签名。

另将两个 x64 二进制与 [PyDivert 4.0.1 的 Windows amd64 wheel](https://pypi.org/project/pydivert/4.0.1/#files) 中的对应文件逐字节比对，内容一致。该 wheel 内 DLL 名为 `WinDivert64.dll`。上述 SHA-256 均以下载时的文件计算。
