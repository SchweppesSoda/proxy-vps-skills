# ProxyConfig Consistency Checks

## What counts as drift

- A provider/source or published artifact is missing from a client where parity
  is expected, or a consumer points at a stale identity.
- An airport-like region base has incomplete HK/TW/SG/JP/US coverage. The exact
  `PO0` base instead requires HK/TW/JP/US: SG is not required. Missing any of
  those four regions still fails; an unexpected PO0 region is also reported.
  Residential, Relay-Res and Dialer-Res keep their partial-region exemption.
  Self-hosted Japan proxy groups (Core, Edge, CMCC, CU) expect JP only. US transfers
  (JP, CMCC-JP, CU-JP, DMIT-PRO, DMIT-EB) and Landed, Dialer-Landed and
  Relay-Landed expect US among the five country suffixes. NonUS is a separate
  pool. These exact names do not exempt unknown airport bases.
  For Landed, check the US and NonUS provider pair in each consuming profile
  with `Sub-Store/tests/test_us_residential_routing.py`. Lite omits the pair.
  Treat Stash's two hidden compatibility aliases and published artifact names
  separately from active provider keys. The region check alone cannot verify
  the producer-to-client mapping.
- A removed provider remains in a group, aggregate, rule, DNS projection,
  comment, cache path, or generated output without an intentional-retention
  record.
- A rule points to a policy group that does not exist, or a provider is
  defined but unused.
- Airport DNS inventory is mixed with Provider Compatibility suffixes/aliases,
  or a DNS projection is missing its intended resolver.
- `generated-writers.json` names a missing input, workflow, validator, target,
  duplicate marker, overlapping selector, or mismatched shared lock.
- A generated target differs from its canonical input/expected generator, a
  workflow diff exceeds its allowlist, or a generated result was hand-edited.
- A CustomRules consumer uses the wrong branch or artifact family, or the
  source/build/checksum chain is incomplete.

The region check evaluates each detected family within its own profile.
A focused leaf keeps its sibling regions for that check. The unfiltered
rule-reference check also resolves names within a single profile. Neither
check proves that a completely absent group family should exist. Use the
repository's membership tests for required menus, order and exclusions.
Do not infer leased lines or DIRECT routing from a carrier label.

## What may be intentional

- A client lacks a protocol or feature and therefore has no equivalent
  provider, DNS projection, or service rule.
- SafeMihomo and Egern Lite deliberately contain a reduced service set while
  preserving the applicable order.
- Provider Compatibility and Airport DNS share Stash physical files but
  own distinct, non-overlapping marker pairs under the same concurrency lock.
- A provider can be client-specific because its source, collection, or
  protocol support differs.
- A manual/LKG entry remains outside a generated marker by explicit contract.

## Evidence and follow-up

Use file/line evidence and the generated-writer index to identify the owner.
Never paste capability-bearing values into the report; report a provider ID,
redacted path shape, or failure class. Suggested follow-ups:

- `proxy-groups` for provider identity, group membership, and source metadata;
- `proxy-dns-routing` for DNS semantics and manual projections;
- `proxy-rule-policy-routing` for policy targets and canonical rule order;
- `proxy-generated-config-sync` for marker/field/whole-file writers, locks,
  transactions, and cross-repository publication.

Separate Git declarations, generated artifacts, authorized download readback,
device cache, saved selection and actual exit. Date each observation and
identify its source, scope and revision or digest. A changed digest requires
a new comparison. Keep earlier observations as history. When evidence is
missing report unknown. Do not fetch live subscriptions as part of this audit.

## Writer locations

Resolve qualified entrypoints, workflows and validator paths only against
external Git inputs named by that writer. The sibling checkout must be present
under its repository name. Missing checkouts give incomplete coverage (exit 2).
For a fully external writer, relative locators use its sole source checkout.
Check same-branch inputs, marker pairs, target paths and the publishing lock
there. A missing source checkout gives exit 2. Keep the reviewed non-PR lock
for workflows that isolate PRs by ref. JSON marks separate branch outputs as
`separate-branch-declaration-only` and live state as `runtime-declaration-only`.
Only local files are inspected. Verify Git revisions and published artifacts separately.
Names ending in ` runtime` identify deployed files outside Git. Check their
ownership declarations without opening live paths or requiring a Git branch.
For systemd triggers check the service command or path watch and its service.
Concurrency groups still constrain shared files. Runtime locking requires
separate review of the implementation.

## Coverage reporting

The global inventory requires six canonical profiles: Egern Full/Lite, Mihomo Mobile/OpenWrt/Safe and Stash. The household input `Mihomo/config/openwrt-home.yaml` is skipped as settings. Dynamic discovery also reports additional supported Egern, Mihomo and Stash profiles; Loon is retired and is never an active discovery target. `checked` (compatibility alias: `scanned`) covers visible definitions and writer structure; it does not run the rule, DNS or kernel validators. `skipped` identifies whole-file generated scopes and any leftover Loon Full/Lite files; the writer-specific validator remains necessary to prove generated bytes. `missing` gives absent canonical profiles and produces exit code 2. Historical Loon parsers and tests remain for explicit archive work. Use the rule audit for an Egern Lite unknown-policy check; intentional Lite service reduction is not a parity failure.
