# Agent 原生节点部署

先从运行进程、单元、配置入口和实际监听确认服务归属，复刻时另核转发路径、客户端内核和订阅支持。兼容时优先在现有原生 Xray 上扩展。独立服务、面板和旧脚本托管的实例按原归属维护，只有任务包含迁移时才更换管理方式。

## 选择实现

| 需要的能力 | 默认选择与核对内容 |
| --- | --- |
| VLESS RAW ENC | Xray 原生 VLESS，核对 RAW/TCP、服务端解密与完整客户端加密参数配对、XUDP 和终端支持。 |
| XHTTP REALITY、TCP Vision REALITY | Xray 分别声明入站。逐个核对端口、传输、路径、模式、认证、SNI、密钥对、short ID 及实际使用的 flow 或 ENC。按客户端逐格式验证。 |
| Shadowsocks（含 SS2022） | 新建入站默认使用 Xray。现有 sing-box 入站沿用原配置，迁移需另行授权。核对客户端兼容性、加密方法、密钥长度及独立 TCP/UDP 监听。SS2022 另核对时钟同步。 |
| Hysteria 2 | 新建默认使用 [Xray 的 HY2 入站](https://xtls.github.io/config/inbounds/hysteria.html)。有独立部署或功能要求时可用原生 Hysteria 2。核对目标版本的认证字段、TLS、证书链或固定指纹、ALPN、UDP 基础端口、每段跳端口和重定向归属。 |
| 其他协议 | 按需求和客户端支持评估 sing-box 的 TUIC、AnyTLS 等。采用前确认目标版本的入站实现与各订阅格式支持。 |

复刻直出时核对 XHTTP、Vision 和 HY2 的实际组合。复刻美国落地时核对 SS2022、RAW ENC 和两项 REALITY 的真实消费者。可共用一个 Xray 实例，也可按独立更新和恢复需要拆分。纯中转和门户网站按各自角色维护。

## Xray 安装与在役升级

新装及获准从旧脚本迁出时，优先用 [XTLS 官方安装器](https://github.com/XTLS/Xray-install)。按架构选[当前稳定版](https://github.com/XTLS/Xray-core/releases/latest)，核对安装器来源、发布包摘要和实际运行版本。可固定安装器提交并用 `install --local` 安装已校验的包。先核对目标路径和安装器启停行为，避免自动启动抢占在用端口。Argosbx、旧增强脚本只作历史参考，不执行其安装或清理流程。

官方默认入口为 `/usr/local/bin/xray`、`/usr/local/etc/xray/config.json` 和 `xray.service`。分实例时核对 `xray@<实例>.service` 实际加载的文件。已有自管单元可沿用其专用账号、凭据注入和启动方式。检查运行账号能读到配置、证书及续期后的文件。不要为解决权限问题放宽私钥的公共读权限。

1. **先验证兼容性。** 比对原端口、认证、证书、跳端口、路由及出口。用目标版本执行 `xray run -test -config <配置>`，核对弃用字段的等价迁移。涉及 REALITY 时先做[客户端与订阅对照](relay-publication.md#reality-握手兼容)，保留可用版本直到关键路径通过。
2. **逐台切换。** 记录旧单元、文件、权限与摘要，准备受限副本和独立管理入口。先测原链路，选低流量窗口，远程停服时设限时回退。按主机依赖串行执行。SSH 中断先独立回读新旧进程、监听和回退状态，再决定下一步。
3. **先验收再清理。** 逐实例核对运行二进制、自启、全部固定监听和受保护服务。区分 UDP 动态出站和固定入站，按原路径复测业务。失败先定向恢复、复测。通过后解除回退保护，按授权只清理已停用且无引用的旧内核、单元和专属文件。核对共享二进制、定时任务、证书续期和其他服务的数据依赖，保留恢复材料。

## 双栈落地出口

新建、扩展或复刻时，先用 IPv4、IPv6 分别访问公网 HTTPS 目标，核实落地机的实际连通性。双栈可用且未指定策略时，新增的代理直出默认 **IPv4 优先，保留 IPv6 回退**。用户可按主机或服务改选 IPv6 优先、内核自动选择或沿用原配置。单栈保持可用地址族，纯转发链路在最终落地核对出口策略。

按入站追踪到实际解析目标域名并发起连接的出站。核对共享出站、分流例外、DNS 地址族限制和源地址绑定。保留既有例外，未经授权不改变其他业务。仅在代理层设置偏好，保留系统 DNS、IPv6 和入站监听。

| 实际出站 | IPv4 优先 | IPv6 优先 | 配置位置 |
| --- | --- | --- | --- |
| Xray Freedom | `UseIPv4v6` | `UseIPv6v4` | 按版本核对 [`streamSettings.sockopt.domainStrategy`](https://xtls.github.io/config/transports/sockopt.html)。[26.3.27](https://github.com/XTLS/Xray-core/blob/v26.3.27/infra/conf/freedom.go#L39-L68) 也支持 Freedom 的 `settings.domainStrategy`，已有 `targetStrategy` 时它优先。保留已符合目标的 `ForceIPv4v6` 等策略。 |
| sing-box 直出 | `prefer_ipv4` | `prefer_ipv6` | 核对 [`route.rules` 的 `resolve` 动作](https://github.com/SagerNet/sing-box/blob/v1.13.11/docs/configuration/route/rule_action.md#L268-L278)及其 `strategy`。只调整目标流量命中的解析策略。 |
| 原生 Hysteria 2 | `"46"` | `"64"` | 在实际命中的 [`direct` 出站](https://v2.hysteria.network/zh/docs/advanced/Full-Server-Config/)设置 `direct.mode`。自动选择用 `auto`。 |

选择自动时按当前版本使用默认选路，选择沿用时保持原字段。优先策略适用于落地端解析的域名，客户端直接传入 IP 时通常已确定地址族。Xray 的 `IPv4v6` 在 IPv4 解析报错或无结果时才查 IPv6，已解析到 IPv4 后的连接超时不触发这种回退。

验收时用真实代理传递域名，按服务核对公网出口。默认策略下，双栈目标应看到落地 IPv4，仅有 AAAA 的目标应看到 IPv6。IPv6 优先时反向验证，自动选择时记录实际结果并分别验证两种地址族。区分机内直连、回环代理和公网入口，记录所选策略、实测范围及恢复方式。

## 从准备到上线

1. **定位。** 读取私有主机台账，核实管理身份、架构、服务管理器、时钟、DNS、现有监听、云安全组及管理组件。新机需要质量首测时先完成首测。选择与客户端兼容的明确 Release，校验架构、来源和上游提供的摘要或签名。
2. **网络基线。** 新机和整机复刻按[Linux 网络验收](linux-network.md)记录调优前的状态，区分本机 TCP、转发与 UDP。保留受支持的系统内核，单独列明需要额外模块、编译、重启或持久化的选项。
3. **生成。** 新建时为每台机器独立生成凭据和协议身份。在役升级和迁移默认保留原身份及客户端参数，换钥另按授权执行。敏感文件仅授权账号可读，优先使用独立受限账号或 systemd credentials。控制台、日志、仓库、技能和工单仅保留脱敏结构。
4. **管理。** 独立服务使用明确的二进制路径、配置入口、工作目录和开机单元，按需授予绑定端口等权限。用目标版本的 `xray run -test -config`、`sing-box check -c` 等原生命令验证具体文件。Hysteria 2 按该版本 CLI 支持的方式验证，必要时用隔离监听试跑。检查启动依赖、失败恢复和现有同名资源，重复执行沿用已确认的身份与端口。
5. **放行。** 按[主机防火墙](host-firewall.md)明确新服务暴露范围。先准备过滤及管理通道保护，再启动新服务。逐个核对实际进程、开机状态、监听及原有服务。安装器示例端口仅作参考。
6. **交付。** 使用目标客户端的真实认证验证出口、HTTPS、下载和 UDP。分别记录直连、前置和中转，按[转发与发布验收](relay-publication.md)核对各跳与已发布格式。新机按[Linux 网络验收](linux-network.md)回读实际连接与出口队列，并列明未测路径。发布前确认客户端可表达完整参数。将实际内核版本、服务与端口归属、防火墙、证书续期和恢复依赖记在私有台账。

原生配置入口见 [Xray VLESS](https://xtls.github.io/config/inbounds/vless.html)、[Xray 传输](https://xtls.github.io/config/transport.html)、[sing-box 入站](https://sing-box.sagernet.org/configuration/inbound/)和 [Hysteria 2 跳端口](https://v2.hysteria.network/docs/advanced/Port-Hopping/)。
