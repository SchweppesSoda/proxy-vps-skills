# ProxyConfig Group and Provider Model

## Maintained surfaces

- Mihomo profiles are discovered under `Mihomo/`; the active canonical inputs
  include `AutoMihomo.Mobile.yaml` and `AutoMihomo.OpenWrt.yaml`, while
  `SafeMihomo.yaml` may intentionally be minimal.
- Stash and both Egern profiles have distinct provider and policy shapes.
  Loon remains available in history only.

## Identity graph

```text
subscription/source → collection → published artifact → client consumer
```

Search and record each edge before a rename, deletion, split, or source-only
update. A provider URL/path, Sub-Store collection, cache path, node prefix,
published artifact, visible child group, and policy consumer are separate
objects. The fact that two names look alike is not evidence that they can be
merged.

## Route identity and evidence

Use the private checkout's `Operations/Maintenance/client-boundaries.md` for the
route and client tables. Trace the selection through the provider, actual
entry, relay and exit. Keep these distinctions when proposing a change.

- CMCC-JP and CU-JP use the same self-hosted Japanese proxies. Home prefers the
  China Mobile and China Unicom WANs respectively. Both still use a proxy.
  The OpenWrt baseline retains separate choices without enforcing WAN preference.
  Core and Edge select from the same pool over the device's network.
- Keep each DMIT machine's own exit and US forwarding subscription independent.
  Lite can expose both forwarded sources in one selector without direct DMIT
  entries. A shared menu does not imply a shared source.
- Separate fixed forwarding from a client-selected front hop to a landing.
  PO0 regional entries stay outside ordinary airport pools. PO0 residential
  routes already include their relay. Check the non-US residential front
  independently of Landed and the US front. Inspect embedded Stash leaf
  references and the cache variant alongside client group names.

For a current inventory use the active profile and authorized readback of
each original download. Verify the client format, ordered leaves and actual
connection fields. Trace filtering, cache and saved selections separately.
When offline, describe only the configured scope and the last dated receipt.
Historical counts, test labels, README examples and compatible old names cannot
establish today's nodes. Keep credentials, private endpoints and raw names
from untrusted responses out of reports. For changes use the private
`Sub-Store/README.md` naming and publication procedure. Preserve the route
identity, landing number and full ordinal. Check collisions and selections
using the connection details before retiring a source.

For saved responses, use the repository's `Sub-Store/tools/verify_provider_urls.py`
with `--compare-artifacts BEFORE AFTER --profile PROFILE`. Limit the check
to selected bound paths with repeated `--artifact`. This compares local
bytes against one declared profile. Record capture time and source separately.
Equal counts do not prove matching contents. Equal bytes do not establish
a fresh readback.

`scripts/audit_proxy_refs.py` finds textual consumers, including generated
Home. Default matching searches normalized substrings in one direction. `--exact` preserves spelling, case and punctuation and uses token boundaries for text hits. Repeat `--kind` with reported kinds such as `select`, `mihomo-provider` or `inline-proxy` to narrow the definitions. Check text hits separately for aliases, comments and non-group references. Check the household settings separately for provider keys. Test data,
retired Loon and the obsolete WAN2 profile are outside active discovery.

## Client shapes

- Mihomo: `proxy-providers` define sources; `proxy-groups` consume provider
  names or other groups. Mobile, OpenWrt, and Safe can intentionally differ.
- Stash: Mihomo-like provider/group structures with Stash-specific overrides
  and rule consumers.
- Egern: `policy_groups` and `external` provider pools use Egern-specific
  filters and `auto_test`/`fallback` semantics.

### Landed provider identity

Use the final exit for the provider and selector names. See the Landed table in
`Operations/Maintenance/client-boundaries.md` in the active ProxyConfig checkout.

- Mihomo (including Safe and generated Home) and Stash use `Landed_US` and
  `Landed_NonUS` in provider definitions and `use`. Egern Full appends
  `_Provider` to those names for external pools and `policies`. Lite omits both.
- The selectors stay `Landed-US` and `Landed-NonUS` with client-specific icons.
  Follow each to its own Dialer or Relay front. Never infer geography from
  a legacy Daily or Heavy label alone.
- Mihomo shares a single Landed cache. Stash needs two distinct caches.
  Its published Daily and Heavy variants still reference hidden aliases
  pointing to the US and NonUS fronts respectively. Preserve the aliases
  while those leaves remain in use. Check producer bindings separately
  from client names with `Sub-Store/tests/test_us_residential_routing.py`
  and `Sub-Store/tests/test_provider_url_tools.py`.

## Ordered groups and probes

Use the current repository contract for the panel, business candidates, regional
timings and SNTP rate filters. Check both the displayed group order and the order
of each selector's candidates. The first candidate sets the fresh-import
default. An airport's automatic region and a cross-airport automatic group test
different sets of exits.

Adding a provider does not require an all-node selector. Compare the hidden
external pools with the ordered airport list and trace their direct consumers.
When a provider feeds filtered regions and a remainder pool, preserve those
filters and keep the raw pool out of general selectors. In ProxyConfig check
this with `Sub-Store/tests/test_region_membership.py`.

Validate hidden selectors through resolved client configurations as well as
their rule references. `PT` is hidden and offers `DIRECT`, `Proxy`, `REJECT`.
The separate hidden `PT Download` offers only `DIRECT` and `REJECT` on
Mihomo Mobile and on Home with dedicated download sources. Safe has no PT,
PT Download, Wi-Fi Calling or regional banking selector. A proxy-capable fallback would defeat the download
limit. Full clients keep `Steam CN` and `Game Download CN` hidden with
`DIRECT` first. Keep the visible global `Steam` selector separate. The
visible `Wi-Fi Calling` selector also defaults to `DIRECT`. Check per-client
region names and verify existing selections after an in-place update.

For private routes compare the node, authentication, probe target and fallback
before combining selectors. Keep independent choices when these differ. A
shared private selector must stay out of public menus. Check the exact rules
on both sides of any home-network exception, and test the private destination
separately from its probe.

In Mihomo and Stash, give identical ordered lists a shared YAML sequence
anchor. Each business still has its own selector. For probe options, compose
mapping anchors from distinct fields so the repository's strict YAML loader
can reject duplicate keys. A sequence alias supplies the whole list. YAML
does not splice one sequence into another. Keep lists with different defaults,
regional restrictions or tail choices distinct. Use native expanded policies in
Egern while its maintained profile readers require alias-free YAML.

Validate the resolved membership, timing units and provider filters for each
affected client. For a geographic split, check the final egress on representative
leaf names containing more than one location. Check each landing group’s allowed
front-hop regions separately from its exit filter. When a published leaf embeds an
old front-hop name, trace its exact artifact variant and keep that route working
through the rename. The shared subscription identity and cache may outlive the
visible name.

## Operation checklist

### Source-only update

Audit the old and new source host/path, provider key, collection, cache path,
prefix, and policy path. Change only source metadata when visible group names
are stable. Use `Sub-Store/tools/sync_provider_urls.py` and
`Sub-Store/tools/verify_provider_urls.py` when their existing modes cover the
requested source change. Redact capability URLs and tokens in all output.

### Add or split

Decide the source, collection, artifact, visible name, regions, filters,
prefix, flattening, and inclusion in region/service/relay aggregates. Update
only clients with the corresponding structure. If the source is shared, keep
one source identity and make the visible split explicit.

### Rename or delete

Find provider/source aliases, visible groups, region aggregators, service
groups, rule targets, DNS exceptions, comments, order documentation, and
generated consumers. Decide whether to remove, replace, or retain a temporary
alias. Never remove an LKG source or artifact merely because `managed=false`.

### Generated handoff

If the operation changes an owned marker, selected field, whole-file derivative,
writer input, or publication workflow, load
`proxy-generated-config-sync`. It verifies non-overlapping scope, shared
concurrency, transaction behavior, and the correct validator; this model
continues to supply the semantic group decision.

## Final report

Report files changed, old references removed, new references added, client
asymmetry intentionally retained, generated handoffs performed, and any
source/artifact decision deferred because the repository could not determine
it safely.
