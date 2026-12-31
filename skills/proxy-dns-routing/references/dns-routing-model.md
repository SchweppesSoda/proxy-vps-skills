# ProxyConfig DNS Routing Model

## Client surfaces and source of truth

- Mihomo Mobile/OpenWrt/Safe profiles use
  `dns.proxy-server-nameserver-policy`, `nameserver`, and related resolver
  keys. Discover the maintained profiles under `Mihomo/`; do not use a generic
  legacy profile path as a universal source.
- Stash uses its YAML DNS mappings.
  Egern uses `dns.upstreams` and `dns.forward`.

The maintained clients can have intentional differences. Record why a projection is
missing instead of silently manufacturing parity.

Check Home DNS in the OpenWrt baseline and compare the generated Home through
its owner. The DNS audit skips Home even if its baseline is missing, reporting
incomplete coverage in that case. Retired Loon and OpenWrt WAN2 files are
outside active discovery. For a gateway discrepancy compare the installed
profile, runtime listener, fake-IP settings and additional hosts with verified
local overrides before changing any canonical inputs. Network-based phone DNS
selection is a separate test.

The audit reads the maintained block layouts. A multiline server list counts
as one policy. A hostname filter includes relevant parent suffixes and wildcard
candidates as well as descendant entries. Review precedence separately.
An unresolved or empty Egern forward target is an issue (exit 1).
The audit does not resolve hostnames or load remote rule sets.

## Two automated writers

### Airport DNS

`Sub-Store/config/airport-domain-sources.json` selects the reviewed Mihomo
Mobile profile and non-secret source metadata. The Airport DNS CLI discovers
live node server domains and replaces only the `AUTO-GENERATED AIRPORT DNS`
marker in `Stash/AutoStash.yaml`.

The same run replaces the `AUTO-GENERATED PROVIDER DOMAINS` marker in
CustomRules `sources/manual/AirportServers.yaml` and
`AirportServersCTC.yaml`. CTC pinned entries remain outside the marker. The
external source and local projections are separate repository targets but one
reviewed writer/publication sequence.

`--airportservers` checks local consumer references and the presence of
both source files in a sibling CustomRules checkout. Missing sibling sources
give exit 2. An old list under ProxyConfig cannot replace those inputs.
Check marker contents and published lists with their own workflow.

### Provider Compatibility

`Sub-Store/config/provider-compat/registry.json` and its provider JSON files
describe non-secret policy. Use the writer index for each client's owned
REAL-IP, HOSTS, DNS, RESOLVERS and EGRESS markers. Airport DNS mappings
and CustomRules sources have separate owners. Pass the OpenWrt baseline and
household settings to the Home generator, which owns the resulting file.

Both writers can touch Stash, so they must use the same
`generated-file-writers-main` concurrency group and non-overlapping markers.
The generated-writer index is the compact ownership map; the automation docs,
CLI, and tests provide the detailed parser/render/transaction contract.

## Domain projection rules

- Airport node-server inventory is not the same as provider fake-IP/hosts
  compatibility. Do not add compatibility suffixes to AirportServers merely
  because both are DNS-related.
- Egern's AirportServers remote rule set is an external projection. A CTC
  remote list or provider-specific Egern mapping is not automatically changed
  by the Airport DNS CLI.
- Stash Airport DNS maps suffixes to its domestic resolver list. Use the
  active manifest and writer for the projection.

## Validation checklist

1. Check the requested domain/mapping; use `audit_dns_routing.py --domain` when
   helpful. Include `--airportservers` only when the inventory or lists change.
   A focused search is sufficient for a narrow, understood manual mapping.
2. Check Egern upstream references and wildcard forms, Mihomo policy keys,
   and manual Stash sections.
3. If a writer is involved, run its dry-run/check mode, marker/ownership test,
   client validators, and `git diff --check` as declared by its workflow.
4. Confirm no raw capability URL, token, credential, or full provider source
   was copied into a manifest, generated index, log, or report.
5. Report external CustomRules changes separately; no local audit can pretend
   that an unpushed cross-repository source is already published.
