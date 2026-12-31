# proxy-vps-skills

这是给 `ProxyConfig` 使用的 Codex skills 集合，把跨客户端代理配置维护中
容易漏改、容易漂移、容易误写 generated 文件的操作沉淀成可复用工作流。
当前覆盖 Mihomo、Stash、Egern、与 CustomRules 的公开规则产物关系，以及新代理落地 VPS 的接入。

## Skills

| Skill | 用途 | 触发边界 |
| --- | --- | --- |
| [`vps-proxy-onboarding`](skills/vps-proxy-onboarding/SKILL.md) | VPS 开荒、在役标准化配置和迁移，核对 SSH 和 Electerm 身份、防火墙及 [TCP 与 MTU](skills/vps-proxy-onboarding/references/linux-network.md)，接入节点并验收转发和订阅。 | 按角色评估网络，新节点默认部署原生代理。单独登录或管理书签不触发调优。 |
| [`proxy-groups`](skills/proxy-groups/SKILL.md) | 维护代理组、provider source、Sub-Store collection、节点前缀和消费者引用。 | 普通 provider/group 身份、成员和 source 变更；跨 generated writer 时联合 `proxy-generated-config-sync`。 |
| [`proxy-dns-routing`](skills/proxy-dns-routing/SKILL.md) | 维护 AirportServers、机场节点域名、DoH、DNS upstream、Host 映射和实际 DNS 解析。 | 普通 DNS 语义和人工投影；涉及 Airport DNS/Provider Compatibility writer 时联合 generated skill。 |
| [`proxy-rule-policy-routing`](skills/proxy-rule-policy-routing/SKILL.md) | 维护 rule-provider、规则顺序和 rule-to-policy 映射。 | 普通规则与策略语义；涉及 CustomRules build、marker 或派生文件时联合 generated skill。 |
| [`proxy-config-consistency-audit`](skills/proxy-config-consistency-audit/SKILL.md) | 只读检查现役客户端的 inventory、provider/group 与 generated writer 结构；领域语义由对应审计补充。 | 用户要求的审计或跨领域漂移；不作为每次修改的前后置门禁。 |
| [`proxy-generated-config-sync`](skills/proxy-generated-config-sync/SKILL.md) | 维护 generated writer ownership、marker/field/whole-file scope、锁、事务和跨仓发布边界。 | 按实际 writer 和[交付边界](skills/proxy-generated-config-sync/references/generated-writer-contract.md#delivery-boundaries)处理标记、整份派生、运行任务和发布。 |

## 安装

发布到远程仓库后，分别安装需要的 skill：

```powershell
npx skills add SchweppesSoda/proxy-vps-skills --skill proxy-groups
npx skills add SchweppesSoda/proxy-vps-skills --skill proxy-dns-routing
npx skills add SchweppesSoda/proxy-vps-skills --skill proxy-rule-policy-routing
npx skills add SchweppesSoda/proxy-vps-skills --skill proxy-config-consistency-audit
npx skills add SchweppesSoda/proxy-vps-skills --skill proxy-generated-config-sync
npx skills add SchweppesSoda/proxy-vps-skills --skill vps-proxy-onboarding
```

`npx` 从远程仓库安装，无法取得仅在本地的改动。开发时可直接在源码目录运行测试。按[维护约定](AGENTS.md#skill-修改)和当次授权决定是否同步本机。

### 两台机器之间接续维护

换机时先在源码仓库执行 `git fetch origin` 和 `git status -sb`。工作区干净且仅落后时，用 `git merge --ff-only origin/main`。两边各有提交时，先用 `git log --left-right --oneline HEAD...origin/main` 核对各自的改动，再合并并验证。

源码、个人安装和业务仓库 CI 固定的版本需要分别核对。对本次用到的技能，比较 `skills/<名称>/` 和实际安装目录中的入口、引用及脚本，忽略换行和缓存差异。若存在本机定制，先保留差异。安装授权和同步范围见[维护约定](AGENTS.md#skill-修改)。CI 固定版本只跟随已发布且经过审阅的提交更新。

在源码仓库运行 [换机核对工具](tools/check_skill_sync.py)。只需 Python 3.10+ 和 Git，可在 Windows、macOS 和 Linux 使用。工具离线只读，不安装、不修改个人副本或 CI。

```sh
python -B tools/check_skill_sync.py
python -B tools/check_skill_sync.py --install-root "<个人技能目录>" --proxyconfig-root "<ProxyConfig 根目录>" --skill proxy-groups --json
```

未指定目录时，检查 `CODEX_HOME` 下的 `skills`，未设置时使用 `~/.codex/skills`，并读取同级 ProxyConfig 的 `check-rule-sources.yml`。如实际加载的是其他安装目录，显式传入该目录。可重复 `--skill` 限定个人副本。工具同时核对源码 HEAD、整个 `skills/` 的未提交改动和工作流固定的审计脚本，忽略 CRLF/LF 和缓存差异。额外文件仅显示数量。先保留个人定制，再按授权同步，完成后复查。

工具从 `check-rule-sources.yml` 核对固定版本。旧版直接读取工作流内的 `actions/checkout`。新版只有在工作流明确调用一次 `uses: ./.github/actions/check-routing` 时，才读取共享的 `.github/actions/check-routing/action.yml`。两种格式均要求块式 `with` 和唯一的 40 位提交 SHA。直接 checkout 与共享调用并存、重复调用或动态版本均视为无法核实。

退出 0 表示所查副本及审计脚本内容一致。固定提交不同但审计脚本相同会单列 `same-auditor-different-commit`。退出 1 表示存在差异或技能源码有未提交改动。退出 2 表示无法完成核对，例如本地缺少固定提交、被调用的 action 缺失或版本来源有歧义。换机前另行核对上游和未发布事项。

### 常见联合路由

| 变更 | 必选 skill | 条件性联动 |
| --- | --- | --- |
| provider URL/path/collection | `proxy-groups` | URL host 同时是节点解析对象时加 `proxy-dns-routing`；跨 generated scope 时再加 generated skill。 |
| 可见 group/policy rename | `proxy-groups` | 存在 rule consumer 时加 `proxy-rule-policy-routing`。 |
| rule target add/remap/delete | `proxy-rule-policy-routing` | 同时新增、删除或重命名 group 时加 `proxy-groups`。 |
| Airport DNS / Provider Compatibility / derivative / publication | 对应 domain skill | 必须同时使用 `proxy-generated-config-sync`。 |

## Source of truth

从 ProxyConfig 的 `Sub-Store/config/generated-writers.json` 查输入、写入范围、入口、锁和校验器。六份客户端源独立维护，Home 由 OpenWrt 基线与家庭清单生成。各端保留人工区与声明的受控标记。[生成归属与发布](skills/proxy-generated-config-sync/references/generated-writer-contract.md#canonical-versus-generated)说明跨仓与设备边界。

查[线路和来源](skills/proxy-groups/references/proxyconfig-group-model.md#route-identity-and-evidence)时，区分本地配置、实际订阅、客户端筛选与已加载内容。现役清单只依据获准的原入口回读。离线只能报告本地文件和带日期的上次回执。部署与恢复依照私有仓库 `Operations/README.md`、`Operations/INDEX.md`，公开技能保留方法与定位路径。

## 推荐用法

在 Codex 中点名 skill，例如：

```text
用 $proxy-groups 检查一个 provider rename 的 source → collection → artifact → consumer 链。
```

```text
用 $proxy-dns-routing 审计 AirportServers 和某个节点域名的 DNS 路径。
```

```text
用 $proxy-rule-policy-routing 调整规则并核对 AI → PayPal → Banking HK（有此规则时）→ Banking → Crypto 顺序。
```

```text
用 $proxy-generated-config-sync review Provider Compatibility writer 的 marker 和锁。
```

```text
用 $proxy-config-consistency-audit 审计当前 ProxyConfig 的跨客户端和 generated 漂移。
```

## 审计脚本

命令中的 `<proxyconfig-root>` 是包含 `Mihomo/`、`Stash/`、`Egern/` 的 checkout；`<proxy-vps-skills-root>` 是包含 `skills/` 的 checkout。
不要把本机盘符或个人安装路径写进 skill、日志或提交：

```powershell
& "<python>" "<proxy-vps-skills-root>/skills/proxy-groups/scripts/audit_proxy_refs.py" "<proxyconfig-root>" --target "<name>"
& "<python>" "<proxy-vps-skills-root>/skills/proxy-dns-routing/scripts/audit_dns_routing.py" "<proxyconfig-root>" --airportservers
& "<python>" "<proxyconfig-root>/Egern/tests/audit_rule_sources.py" "<proxy-vps-skills-root>/skills/proxy-rule-policy-routing/scripts/audit_rule_policy_refs.py" "<proxyconfig-root>"
& "<python>" "<proxy-vps-skills-root>/skills/proxy-config-consistency-audit/scripts/audit_proxy_consistency.py" "<proxyconfig-root>"
```

OpenWrt Home 由 ProxyConfig 原生成器拥有；Egern Full/Lite 独立维护，旧 SH/GZ 派生链已退役。共享 CustomRules `Surge/*.list` 仍是 Egern 使用的规则格式，不代表维护 Surge 或恢复 Loon 客户端。

规则与全局审计报告 `checked`、`skipped`、`missing`，全局另保留 `scanned` 兼容键。缺少必需维护源时退出 2；发现派生文件不等于已重建验证。现役覆盖和语义边界见[审计覆盖合同](skills/proxy-config-consistency-audit/references/consistency-checks.md#coverage-reporting)。

## 设计边界

- 普通 group、DNS、rule 工作分别由前三个 domain skill 负责；generated
  skill 只在跨越 writer 合同时触发。
- 同一物理文件允许多个 writer，但 marker/field scope 必须不重叠且共享同一
  concurrency group。
- generated 文件只能由授权 repo-owned CLI/generator 生成；手工配置主体和
  canonical input 保持在其各自 scope。
- consistency audit 是只读入口；需要修复时转交具体 domain skill，再由
  generated skill 负责生成/发布验收。
- 不在 skill 内复制仓库同步算法、provider inventory 或 secret-bearing source。

## 仓库维护入口

[AGENTS.md](./AGENTS.md) 记录本仓 `main`、单仓写入、验证与提交约定。此仓只维护工作流和审计工具；公共规则源与发布在 [CustomRules](https://github.com/SchweppesSoda/CustomRules)，运维脚本在 [VPS-Toolkit](https://github.com/SchweppesSoda/VPS-Toolkit)，配置及设备恢复资料在各自私有仓库。获准同步时只更新涉及的个人安装副本。仅改仓库 README/AGENTS 无需重装 skill。


## 渐进读取与完成标准

`SKILL.md` 只保留能力边界、路由和关键合同；`references/` 承载有条件的业务细节。
从任务对象与直接消费者开始，重命名/删除共享身份才扩展引用检查。无需每次
先后运行全局审计。`--target`、`--domain`、`--policy` 主要聚焦报告，脚本仍可执行
共享检查；不要把既有无关发现自动升级为本次修复范围。Mihomo kernel helper 用
重复 `--config` 限定受影响 profiles。正式生成/发布保留对应门禁。

本地完成包括请求的修改、相关生成/检查、文档和范围明确的提交。已授权的操作
继续执行；没有发布授权时报告已完成的本地结果和待发布状态。

[独立 CI](.github/workflows/test-skills.yml) 在 Linux、Windows、macOS 运行仓内合成样例、技能入口及链接检查，无需私有仓库。换机工具及入口检查用 `python -B -m unittest discover -s tests`。本仓根目录离线验证修改的脚本时，按对应目录执行 `python -B -m unittest discover -s skills/<skill>/tests -p "test_*.py"`。安装同步遵循会话范围。仅改源码时报告源码与本机副本的版本差异，不把源码检查当作已安装。

路由复核示例：

| 请求 | 主路由及范围 |
| --- | --- |
| 只改一个人工 DNS mapping | DNS；该 mapping/upstream 引用，非全部 writer |
| 把某服务改到已有策略组 | Rule；目标与邻接顺序，不重做组定义 |
| provider 改名并清理消费者 | Groups；跨客户端 aliases，存在 rule 消费者才联动 Rule |
| 查询现役节点或改名前置 | Groups 核实实际订阅、筛选与命名。涉及静态叶、缓存或交付时联动 Generated |
| 修复 Home 生成逻辑 | Generated；Home tests/check 与受影响语义，非全部流水线 |
| 审计并修复所有客户端漂移 | Audit 后按发现进入维护路由；原请求已包含修复授权 |
| 只改 Skill 或 README | 核对 frontmatter、路径、链接与路由。脚本变化运行对应 tests，现场操作按会话范围 |
