# ProxyConfig Rule Policy Model

## CustomRules source, artifact, and consumer chain

CustomRules has two deliberate branches with different ownership:

```text
main reviewed sources/catalogs/toolchain
        → Auto Build Rules
auto-build generated YAML/MRS/LIST + manifest/checksums
        → client rule-provider consumers
```

Use the same MetaCubeX revision for domain and IP inputs in a build. Keep
supplemental UA and process conditions in CustomRules. Change reviewed
address exceptions in its business IP policy and derive the partitions from
the aggregate members. Check the current consumers before retiring a path.
Never hand-edit auto-build. Verify the build, MRS and published paths before
switching client URLs or pinning a new validator in ProxyConfig CI.

If a source change also touches a generated marker, selected field, whole-file
derivative, diff allowlist, lock, or cross-repository publication, load
`proxy-generated-config-sync`. That skill owns writer scope and publication
hygiene; this reference remains authoritative for rule semantics and order.

## Main Surfaces

- Mihomo Mobile/OpenWrt/Safe: `rules` consume names from `rule-providers`; service groups live under `proxy-groups`.
- Stash: Mihomo-style `rules`, `rule-providers`, and `proxy-groups`, with Stash-specific providers where required.
- Egern Full/Lite: independent canonical profiles; `rules` contain `match` plus `policy`, and service groups live under `policy_groups`. Lite may deliberately map dedicated services to `Proxy`.
- Loon Full/Lite are retired and excluded from active audits even when files remain. Historical parsers and tests retain `[Remote Rule]` support for explicit archive work.

## Canonical Full Order

Full configurations must preserve this exact logical order. Multiple providers
belonging to the same named service remain adjacent. Safe/Lite configurations
may omit services, but their remaining services must form a subsequence of this
order.

1. Company intranet, SSID, LAN, private domain/IP and client hard rules,
   followed by [download, tracker and calling rules](#download-tracker-and-calling-rules).
2. `MyDirect`, then `MyProxy`.
3. Ad blocking and HTTPDNS handling.
4. Global AI non-address rules, then Apple Intelligence when separate.
5. `PayPal`, optional `Banking HK`, `Banking`, `Crypto`, active and contiguous.
6. `Telegram`, `Discord`, `Twitter`, `TikTok`.
7. `Emby`, `YouTube`, `Spotify`, `Netflix`, `Disney`.
8. Route Apple Push domains, Apple Media (TV then Music), Apple CN and Apple in order.
9. Regional media block: `Asian TV`, `Global TV`, `CN Mainland TV`.
10. Check platform and tool rules in this order.
    Steam CN → GameDownload CN → Microsoft CN → GitHub → Microsoft →
    Scholar Global → Google FCM → GameDownload → Steam → Speedtest.
11. Broad non-CN/global proxy domains.
12. Narrow domestic services: AI CN; Scholar CN; WeChat/NetEase/Tencent and
    similar reviewed service domains.
13. Broad CN domains and domestic geographic domains, then `PublicTracker`
    as the last domain rule immediately before service addresses.
14. Keep the service address subsequence Claude → Apple Push → Telegram →
    Twitter → Google FCM → YouTube → Netflix → Google. Egern places mainland
    media addresses before Google and Steam after it. Test overlaps on each client.
15. Broad proxy addresses use IP/Proxy.
16. China address fallbacks include the Egern resolver exceptions in
    Address/Classical/China, IP/China and the full profile’s GEOIP rule.
17. Exactly one final catch-all, last, routed to `Final`.

`Classical/Special` and `Classical/DirectCompatibility` are retired. Remove
stale LIST and YAML references even when a previous snapshot is available.
Preserve the explicit resolver bootstrap for the DNS endpoints each client
uses.
GoogleGlobal, redundant GeolocationCN and separate Apple Intelligence
can disappear during migration. Safe can fold Apple Intelligence into AI.
Validate each retained source and its order without restoring removed entries.

When splitting a service out of the general AI group, trace the aggregate’s
reviewed compatibility supplements. Place the service domains and its precise
supplement ahead of the aggregate. For Google Gemini, the verification redirect
and app endpoints share the service exit. Check ordinary searches on the shared
verification host and the separate cryptocurrency exchange against their intended
policies in each client.

Use the AppleTV and AppleMusic domain sets for Apple Media. Keep application
and News conditions out of this selector. Lite maps both domain sets and
Apple CN to Apple while keeping Apple Push separate. Safe omits dedicated
Apple selectors. Apple precedes regional TV so a broad global-media list
cannot absorb its media domains. Within regional TV, Asian TV precedes Global TV and
CN Mainland TV remains the last media family.
Identify regional media by source even when Lite maps two regions to Proxy.
Probe iq.com and both international process IDs against an iQIYI mainland
address, then probe the address alone. Registration alone cannot establish
product or region. Verify Spotify and NetEase Music by domain or application
before shared networks. YouTube Music follows YouTube. Safe uses Proxy.
Review dedicated address changes against service documentation, registration,
BGP coverage and the upstream list. Keep transient route gaps visible in the
weekly report. Do not expand exceptions to silence general Google or Proxy
warnings. Include aggregate members and standalone HTTPDNS lists.
Keep the intentional OpenAI keyword separate from the exact Gemini hosts.

GitHub routes to `Proxy` before the general Microsoft set because the upstream
Microsoft list includes GitHub domains. The Microsoft CN guard keeps its earlier
`Domestic` position.

The non-address segment includes DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD,
DOMAIN-WILDCARD, USER-AGENT, PROCESS-NAME and URL-REGEX. Preserve their literal
rules, relative order and targets in the owning business block; classical syntax
does not make them address rules. All such business rules, even an unfamiliar
service name or inline GEOSITE/domain rule, precede service addresses. IP-CIDR,
IP-CIDR6 and IP-ASN belong to the address segment; ASN must not be represented as
an ipcidr MRS. Do not infer WeChat from shared Tencent networks or ASNs.

Address rules supplement IP-literal or already-resolved traffic. Service
addresses remain above broad Proxy and CN address rules so those tails cannot
swallow a known service. Only maintained private, LAN and company rules
and the two reviewed Stash HTTPDNS providers below have early address exceptions.
An arbitrary DIRECT CIDR, a name containing Private/Special, or another classical
provider is not an exception. Private set members must remain local/reserved
CIDRs, not public networks or ASNs. SafeMihomo's reviewed company `9.0.0.0/8`
remains a client hard rule. Local AND conditions may use supported NETWORK,
DST-PORT/SRC-PORT and target CIDR leaves only: at least one local/reserved target
CIDR is required, every address condition must be local, and unknown, nested
OR/NOT or public-address conditions never receive this exception.

`Stash-HTTPDNS-Block` and `Stash-HTTPDNS-Loon-Extra` may retain their public CIDRs
in the early HTTPDNS block only with policy `HTTPDNS` and their exact maintained
source URLs. This is a restored HTTPDNS handling contract, not a general exemption
for HTTPDNS-named providers. Actual snapshot contents still require validation;
an unknown source or unsupported syntax cannot pass.

SafeMihomo keeps its existing minimal features. Its tail is global non-address,
domestic non-address, any already-enabled service addresses, Proxy IP, China IP,
Final. The Google/CN overlap `103.104.155.0/24` goes to Proxy before China IP,
including on Safe without adding a general Google provider. Applying this
order does not add missing services to Safe or Lite.

## Download, tracker and calling rules

Safe omits PT, PT Download, PublicTracker, Wi-Fi Calling and regional banking.
On the other profiles, below local exceptions check these sources and their
selectors before manual overrides, AI and broad geographic rules.

- `Classical/PTDownload` → `PT Download` on Mihomo Mobile. Only exact
  `PROCESS-NAME` entries belong in this classical YAML. A matching download
  process takes precedence even for tracker requests. Verify what the client
  can identify. Test the browser, downloader and shared-purpose transfer tools
  separately. Include an unrelated process as a negative case.
- `PT` → `PT` for reviewed site and tracker domains on these profiles. A domain
  match cannot identify the traffic exchanged with arbitrary peer addresses.
- `WiFiCalling` → `Wi-Fi Calling` for exact non-mainland ePDG hosts.
  Exclude MCC 460 and 461 from this set. In an off-home probe, check
  that MCC 460 reaches China → `Domestic` and a reviewed non-mainland
  gateway reaches the selector. Also test unrelated hosts and the home
  Wi-Fi exception. Verify registration and calls on the device separately.

The later `PublicTracker` set reuses the hidden `PT` selector. Keep one
reference between the China domain set and the first service address
(`IP/Claude`) on the five non-Safe canonical profiles. Safe goes directly from China to Claude IP. Check generated Home separately.
Egern uses `Surge/PublicTracker.list`. Mihomo and Stash use
`Custom-PublicTracker` with `Mihomo/PublicTracker.mrs`, domain behavior
and the matching YAML companion. Use exact reviewed hostnames only. Check a
matching hostname, an unlisted child, an unrelated address and a service with
an earlier domain match. Hostname rules cover all ports and paths on that
host. Avoid catch-all port and protocol rules. Preserve the earlier `PT`
and local `PT Download` rules and the existing final catch-all.

A router cannot infer a remote LAN device's process name. Use a confirmed,
dedicated source address only when its ownership and scope are established.
Never assume a shared NAS or workstation is a download-only client. Do not
claim peer traffic is direct based on a tracker probe or a fixed port list.

## Mihomo source-IP selectors

`SRC-IP-CIDR,192.0.2.10/32,Device egress` matches connections from one IPv4
address. Use `/128` for one IPv6 address. Both families also accept subnet
prefixes. The content audit checks the numeric CIDR prefix. The reference audit
checks that the target resolves in the same Mihomo profile. Choosing `PASS`
in the target group lets matching connections continue to the next rule.

The profile owns the placement of each source rule and the group's candidates
and default. Its tests should cover those choices. Destination-service ordering
uses the surrounding destination rules. The final catch-all must still be last.

For Home, the household settings supply the phone bindings. Keep the common
menu in the baseline and let the Home generator write selectors and source
rules. See the active checkout's `Mihomo/docs/usage.md` and
`Sub-Store/tests/test_generate_openwrt_home_profile.py`. The canonical rule
audit excludes the generated profile.

### OpenClash rule caches

Compare every rule-provider basename in the baseline and Home. OpenClash can
flatten different subdirectories onto the same cache path. Keep domain and IP
basenames distinct while preserving each source URL. At authorized deployment
verify the active runtime paths, disk MRS types and counts, controller results
and matching build digests independently of node caches. Two nonempty controller
entries can share a single overwritten file. Never seed both paths from it.

## Finance Precedence Contract

The active rule sequence immediately after the last AI non-address rule,
including Apple Intelligence when present, follows this order.

```text
PayPal
Banking HK (when present)
Banking
Crypto
```

Identify the optional regional rule by the `Banking/HongKongMacau` artifact path or `Custom-Banking-HK` provider. Older profiles can keep the three-rule block. A regional rule must appear once between PayPal and general Banking, even when Lite maps both banking sources to `Proxy`. Comments and blank lines are harmless; another active rule between these entries is a violation. Claude IP or another address rule targeting `AI Suite` belongs to the later address block and never resets the finance boundary.

The regional banking source includes independently identified Hong Kong and
Macau payment hosts. Probe the regional wallet, a mainland payment host,
and the mainland banking exception separately. Shared international domains
must retain their reviewed common policy.

For explicitly requested historical Loon edits, numeric tag prefixes preserve the displayed sequence after moving a block.

## CN Guard Model

Keep `AICN`, `MicrosoftCN` and `ScholarCN` on `Domestic`. Full
profiles use `SteamCN` → `Steam CN` and `GameDownloadCN` → `Game Download CN`.
Steam CN precedes GameDownload CN. Both precede Microsoft CN so the Xbox
asset hosts reach the game selector before their Microsoft suffix. Keep
shared Windows updates out of the game sets. Probe both identities and an
unrelated host. A change to `Domestic` should leave dedicated
download selectors independent. Lite maps the two sources to `Domestic`. Safe omits both. Keep the global service rules ahead
of broad global and CN catch-alls.

Do not restore `GoogleCN` or `PayPalCN`. The former was an ineffective attempt
to guard Google before a broad rule; the latter duplicated a service for which
the configured upstream did not provide a valid CN subset. Their old providers,
comments, and references are stale.

## Generated Rule-Set Contract

- Mihomo/Stash consume CustomRules domain and IP MRS artifacts with matching
  `domain` and `ipcidr` behavior.
- Egern uses LIST files. Reuse the same domain set for Discord, GitHub and
  Policy/Steam. Use NonIP partitions for extra application conditions and
  Address partitions for approved CIDRs. Remove empty address subscriptions.
  Historical Loon parsing supports LIST inputs.
- `Mihomo/IP/<Service>.*` and `Surge/IP/<Service>.list` are IP-only; a domain
  provider may never point at those paths.
- Address partitions stay classical and preserve CIDR/ASN members. A NonIP
  partition may additionally have a domain MRS only when its actual members are
  exclusively DOMAIN/DOMAIN-SUFFIX. Directory names and manifest behavior do not
  substitute for content validation.
- Emby has one public automatic set: reviewed manual Emby union MetaCubeX
  `category-emby`. Clients must not stack a second Emby provider beside it.
- Unused YAML rule providers are errors. Disabled/commented rules and Loon
  plugin declarations are not active rule references.

Keep service icons on the curated CustomRules main branch as specified by
`Operations/Maintenance/client-boundaries.md`. Preserve each client's icon
when changing only a rule target.

## Content Validation Contract

The audit has two explicit scopes. With no artifact input it checks references,
provider declarations, canonical order and required final catch-alls; it does not
prove the contents of a remote rule set. Use this mode for focused reference
edits. For mixed-content migration or a domain/address acceptance gate, supply
the verified local output from the matching CustomRules `auto-build` revision.

For ProxyConfig run its Egern adapter from the checkout root. Use the auditor
revision pinned by `.github/actions/check-routing/action.yml` to reproduce CI.
Use the same entry point for testing skill changes against a local checkout.
The adapter checks six canonical profiles. Verify generated Home with its
writer and include both Stash snapshots for the seven-profile replay.
Use the same artifacts in the source check, order audit and first-match tests.

```text
python -B Sub-Store/tools/generate_openwrt_home_profile.py --check
python -B tools/check_rule_sources.py --validator <CustomRules>/scripts/verify_consumers.py --proxyconfig-root . --output <verified-output> --include-generated
python Egern/tests/audit_rule_sources.py <skill-root>/scripts/audit_rule_policy_refs.py .
python Egern/tests/audit_rule_sources.py <skill-root>/scripts/audit_rule_policy_refs.py . --artifact-root <verified-output> --external-artifacts <HTTPDNS-snapshot-mapping.json>
python Egern/tests/check_rule_layer_regressions.py --auditor <skill-root>/scripts/audit_rule_policy_refs.py --artifact-root <verified-output> --external-artifacts <HTTPDNS-snapshot-mapping.json>
```

The adapter expands each exact domain or IP, protocol and destination port
combination. An exact hostname with TCP or UDP and a single destination port
is a non-address rule. Keep it ahead of public address rules. Only the
supported local IP combinations qualify for the local address exception. The
standalone auditor reports unexpanded Egern AND rules as incomplete even
when filtering another policy. Verify each affected rule and its relative
position with the profile tests. Keep raw JSON and configuration lines out
of shared logs.

Only the exact `auto-build`/`refs/heads/auto-build` generated URLs map to these
local artifacts. A main, master, tag or other-ref URL is a source contract violation,
even when its relative file happens to exist locally. Both HTTPDNS sources under
CustomRules `main/Stash/Rules/` require separately bound external snapshots.

Content mode expands active LIST rules and the same-set YAML accompanying each
MRS, verifies manifest rule counts/hashes, and checks every member's actual type
and early-address exception. YAML provider behavior must match the manifest's
payload encoding, even if a classical payload happens to contain only domains;
typed LIST/text inputs require classical behavior. MRS uses `mrs_behavior`.
It retains address/non-address runs for order checks
without embedding rule snapshots in the report. CustomRules `verify_build` and
its pinned-kernel MRS loading/equivalence gate must run first; this audit does not
decode the compiled MRS bytes itself. Reports identify this limit and record
text hashes, counts and types.

The external mapping is a local schema 1 JSON file. It contains `artifacts`, keyed
by the exact maintained public URL, with `path` relative to the mapping directory,
`format: "text"`, `behavior: "classical"`, and the file's `sha256`. Only these two
reviewed external sources are accepted:

- `Stash-HTTPDNS-Block`: `https://raw.githubusercontent.com/SchweppesSoda/CustomRules/main/Stash/Rules/HTTPDNS.Block.list`
- `Stash-HTTPDNS-Loon-Extra`: `https://raw.githubusercontent.com/SchweppesSoda/CustomRules/main/Stash/Rules/HTTPDNS.Loon-Extra.list`

The caller obtains those public snapshots explicitly; the auditor never fetches
them. Keep snapshots and the mapping in temporary output, not in this skill.
Unavailable inputs, missing policy/matcher fields, unknown rule types, compound
artifact syntax and unreviewed external sources return incomplete coverage (exit
2). Empty external HTTPDNS snapshots are incomplete even with a matching hash;
only a manifest-declared NonIP/Address partition side may be empty. Fully
observed type, hash or order violations return failure (exit 1). Exit 0
requires all requested checks and the six canonical profiles to be complete.
`--policy` filters the displayed references, not the shared content/order gates.

## Mihomo Kernel Validation Contract

After behavioral changes to Mihomo profiles, validate the changed profiles and
affected generated derivatives with the pinned Mihomo version and archive
checksum declared by CustomRules. Comments or documentation alone do not need
a kernel run. Expand to other profiles only for shared parser/template changes
or evidence of a shared failure.
Use an isolated working directory for each profile, seed `GeoSite.dat`, and run
`mihomo -t -f`. A YAML parser only proves syntax; the kernel check additionally
loads Mihomo fields, groups, rules, and the geosite-backed fake-IP filters. It
does not replace rule-order, undefined-policy, provider-type, or URL audits.

Check the platform entries in `CustomRules/sources/toolchain.toml` first. When the local platform lacks a pin, use an authorized supported runner or report the missing kernel check.

The bundled `scripts/validate_mihomo_configs.py` accepts repeatable `--config`
paths relative to the repository. Example (substitute verified local paths):

```text
python scripts/validate_mihomo_configs.py <repo> --mihomo <verified-kernel> --geosite <GeoSite.dat> --config Mihomo/AutoMihomo.Mobile.yaml
```

Run from this skill directory. With no `--config`, the helper checks its default
Mobile, OpenWrt baseline, generated Home and SafeMihomo profiles. A missing default file is an incomplete check.
An explicit `--config` limits the check to the supplied paths. A missing path still fails validation.
Use the broader default mode only when needed. Missing tooling is a
reported verification limit, not a reason to run unrelated tests.

## Bootstrap and Private source exceptions

Stash's leading Provider Compatibility EGRESS block bootstraps the dedicated
DNS endpoints. It is checked against the DNS block in `dns.nameserver-policy`:
only the exact resolver-host DOMAIN/DIRECT or IPv4 /32/DIRECT/no-resolve
projection is exempt from service-address ordering. Both marker pairs, field
placement and complete membership must match. Keep manual DNS endpoint rules
after the closing EGRESS marker and before ordinary routing. Check both the
writer's projection test and the rule audit. An arbitrary public DIRECT rule,
broader subnet or marker label alone does not qualify.

The reviewed Private sources intentionally include special-purpose ranges as
well as LAN addresses. The auditor keeps a separate exact-prefix allowance for
AS112, AMT, NAT64, discard, IETF protocol assignments, documentation and segment
routing SIDs present in those sources. These are defined by the [IANA IPv4
registry](https://www.iana.org/assignments/iana-ipv4-special-registry/) and [IANA
IPv6 registry](https://www.iana.org/assignments/iana-ipv6-special-registry/).
Some are globally reachable; this source exception does not classify them as
private or authorize arbitrary inline early-direct rules. Unreviewed prefixes,
supernets and ASN entries still fail content validation.

## Common Policy Targets

- Hard-coded: `DIRECT`, `REJECT`.
- Mihomo/Stash top-level inline proxy names are also valid rule targets in the
  same profile; a rule does not have to point to a proxy group.
- Core: `Proxy`, `MyProxy`, `MyDirect`, `Domestic`, `Final`.
- High-priority service: `AI Suite`, `PayPal`, `Banking HK`, `Banking`, `Crypto`.
- Service: `Telegram`, `YouTube`, `Netflix`, `Apple Push`, `Apple`, `Microsoft`, `HTTPDNS`, `Speedtest`.
- Media pools: `Global TV`, `Asian TV`, `CN Mainland TV`, `Apple Media`.

## Add Or Remap Rules

- Add or update the service policy group first if it does not exist.
- Add the rule-provider definition only when the client needs one.
- Add the rule entry in the matching section.
- Verify the policy name spelling exactly; spaces matter.

## Removal

- Remove both the rule and unused custom provider when the provider is not shared.
- Do not remove a service group just because one rule was removed; it may be used by other rules or manual selection.
