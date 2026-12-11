# Agent 原生节点部署

由 Agent 在已核实主机上安装官方内核、生成原生配置、维护服务并完成实测。新机按用途选择协议组合。复刻前核实对照机的实际进程、二进制版本、配置入口、监听、转发路径、客户端内核和订阅支持。已有 Argosbx、增强脚本或面板托管的服务按原归属维护，迁移另行规划。

## 选择实现

| 需要的能力 | 默认选择与核对内容 |
| --- | --- |
| VLESS RAW ENC | Xray 原生 VLESS，核对 RAW/TCP、服务端解密与完整客户端加密参数配对、XUDP 和终端支持。 |
| XHTTP REALITY、TCP Vision REALITY | Xray 分别声明入站。逐个核对端口、传输、路径、模式、认证、SNI、密钥对、short ID 及实际使用的 flow 或 ENC。按客户端逐格式验证。 |
| Shadowsocks 2022 | 按现有协议与客户端选 Xray 或 sing-box 原生入站。核对加密方法、密钥长度、时钟同步及独立 TCP/UDP 监听。 |
| Hysteria 2 | 独立部署优先用原生 Hysteria 2。现役 sing-box 入站沿用其配置。核对 TLS、证书链或固定指纹、认证、UDP 基础端口、每段跳端口和重定向归属。 |
| 其他协议 | 按需求和客户端支持评估 sing-box 的 TUIC、AnyTLS 等。采用前确认目标版本的入站实现与各订阅格式支持。 |

[Argosbx 上游脚本](https://github.com/yonggekkk/argosbx/blob/main/argosbx.sh)可用于了解协议组合和客户端字段。以实际安装版本的官方接口为准。避免执行一键安装器、增强脚本及其清理或防火墙步骤。节点新增默认由 Agent 直接维护，保留历史入口供定位旧服务。

复刻直出入口时，常用组合为 Xray 提供 XHTTP、Vision，独立 Hysteria 2 提供 UDP。复刻美国落地时，核对 SS2022、RAW ENC 和两项 REALITY 的真实消费者。SS 与 VLESS 可由同一 Xray 实例管理，服务拆分以独立更新和故障恢复需求为准。只做中转或门户网站的主机按其角色配置。旧单元名可能包含安装器名称，通过监听 PID、可执行文件、版本和有效单元确认归属。

## 从准备到上线

1. **定位。** 读取私有主机台账，核实管理身份、架构、服务管理器、时钟、DNS、现有监听、云安全组及管理组件。新机需要质量首测时先完成首测。选择与客户端兼容的明确 Release，校验架构、来源和上游提供的摘要或签名。
2. **生成。** 使用每台机器独立的凭据和协议身份。通过原生工具生成密钥、证书和认证材料，分别保存服务端与客户端参数。敏感文件仅服务账号可读，优先使用独立受限账号或 systemd credentials。控制台、日志、仓库、技能和工单仅保留脱敏结构。
3. **管理。** 独立服务使用明确的二进制路径、配置入口、工作目录和开机单元，按需授予绑定端口等权限。用目标版本的 `xray run -test -config`、`sing-box check -c` 等原生命令验证具体文件。Hysteria 2 按该版本 CLI 支持的方式验证，必要时用隔离监听试跑。检查启动依赖、失败恢复和现有同名资源，重复执行沿用已确认的身份与端口。
4. **放行。** 按[主机防火墙](host-firewall.md)明确新服务暴露范围。先准备过滤及管理通道保护，再启动新服务。逐个核对实际进程、开机状态、监听及原有服务。安装器示例端口仅作参考。
5. **交付。** 使用目标客户端的真实认证验证出口、HTTPS、下载和 UDP。分别记录直连、前置和中转，按[转发与发布验收](relay-publication.md)核对各跳与已发布格式。发布前确认客户端可表达完整参数。将实际内核版本、服务与端口归属、防火墙、证书续期和恢复依赖记在私有台账。

原生配置入口见 [Xray VLESS](https://xtls.github.io/config/inbounds/vless.html)、[Xray 传输](https://xtls.github.io/config/transport.html)、[sing-box 入站](https://sing-box.sagernet.org/configuration/inbound/)和 [Hysteria 2 跳端口](https://v2.hysteria.network/docs/advanced/Port-Hopping/)。
