# Generated Writer Contract

`Sub-Store/config/generated-writers.json` is a deliberately thin index. It
records stable ownership and routing only; it is not a provider manifest and
must not become a second source of DNS, compatibility, or rule data.

## Index shape

The current schema is `1`:

```json
{
  "schema": 1,
  "writers": [
    {
      "id": "stable-writer-id",
      "inputs": [
        {"repository": "ProxyConfig", "branch": "optional", "path": "relative/input"}
      ],
      "entrypoint": "relative/cli-or-generator",
      "workflow": ".github/workflows/workflow.yml",
      "concurrency_group": "lock-name",
      "targets": [
        {
          "repository": "ProxyConfig",
          "branch": "optional",
          "path": "relative/output",
          "scope": "whole-file",
          "selector": "optional marker or field identity"
        }
      ],
      "delegates_to": ["another-writer-id"],
      "validators": ["non-executable test/check locator"],
      "intentional_exclusions": ["documented non-target"]
    }
  ]
}
```

Declare a branch for external Git inputs and targets. The current repository's
default branch may be omitted. A repository label ending in ` runtime` denotes
deployed state outside Git. For mixed writers, qualify external entrypoints,
workflows and validators with `repo:path` or `owner/repo:path` using a Git
input of that writer. Local paths stay relative to ProxyConfig. A systemd
`.path` or `.service` uses application locks. The concurrency declaration
identifies the shared lock for ownership checks.

For a writer wholly owned by one external checkout, relative entrypoints,
workflows and validator paths belong to that checkout. Validate external
markers on its source branch. Keep runtime and separate artifact branches
as declaration-only until their own acceptance checks run.

CustomRules keeps reviewed inputs on `main` and generated artifacts on
the separate `auto-build` branch.

`targets[].scope` is exactly one of `whole-file`, `marker-pair`, or
`field-selector`. `selector` is required when a path has more than one owned
marker or field; it names the stable marker/field identity without carrying
provider data. A glob path is allowed only when the writer owns a generated
artifact set, such as the CustomRules `auto-build` branch outputs.

The index may name repository IDs and relative paths, entrypoints, workflows,
locks, validators, and intentional exclusions. It must never contain a
capability URL, token, bearer credential, provider response, or other secret.
Provider names and mutable policy belong in the existing airport manifest,
Provider Compatibility registry/provider JSON, CustomRules sources, or the
repository tests that already own them.

`validators` is a routing list, not an executable command list. Never pass an
entry to a shell, `eval`, or a subprocess verbatim. Resolve the locator against
the named repository, workflow, and automation reference, then run only the
documented test or check mode. A string containing arguments records the
intended check shape; it does not grant authority to run a generator,
publisher, network fetch, or write-capable command. A read-only audit reports
an unclear or write-capable validator as skipped.

## Scope rules

- `whole-file`: the target is a derivative. Do not hand-edit it; regenerate
  it from its canonical input and verify the complete output.
- `marker-pair`: replace only the bytes between the exact begin/end marker
  pair. Missing, duplicate, reordered, or differently indented markers fail
  closed. Manual text outside the pair is preserved.
- `field-selector`: replace only the named field range and preserve unowned
  entries when shrinking it.

The owner of a marker or field is not the owner of the surrounding file. Two
writers may therefore share `Stash/AutoStash.yaml`,
but their marker selectors must be non-overlapping and their
`concurrency_group` values must be identical. The current pairs are:

```text
Airport DNS:
  AUTO-GENERATED AIRPORT DNS
Provider Compatibility:
  AUTO-GENERATED PROVIDER-COMPAT REAL-IP
  AUTO-GENERATED PROVIDER-COMPAT HOSTS
  AUTO-GENERATED PROVIDER-COMPAT DNS
  AUTO-GENERATED PROVIDER-COMPAT EGRESS
```

The same separation applies to the two marked AirportServers sources in the
external CustomRules repository. CTC pinned entries are manual and remain
outside the dynamic marker.

## Canonical versus generated

The current canonical/generated boundaries are:

```text
Mihomo/AutoMihomo.Mobile.yaml          canonical input for source discovery
Mihomo/AutoMihomo.OpenWrt.yaml         canonical OpenWrt baseline
Mihomo/AutoMihomo.OpenWrt-Home.yaml    generated whole-file derivative
Mihomo/SafeMihomo.yaml                maintained, intentionally minimal profile
Mihomo/config/openwrt-home.yaml        household settings input
Stash/AutoStash.yaml                  maintained profile with shared markers
Egern/AutoEgern.yaml                  independent full profile
Egern/AutoEgernLite.yaml              independently maintained Lite profile
CustomRules main sources             reviewed canonical rule inputs
CustomRules branch `auto-build`       generated public rule artifacts
```

Do not revive a generic legacy profile path as a universal source. Discover the
maintained profiles present in the repository and use the specific path named
by the active manifest or registry. A canonical profile can be an input to a
generator without itself being generated.

Provider Compatibility may render the provider-compat markers in the OpenWrt
baseline and read the household settings from `Mihomo/config/openwrt-home.yaml`.
The writer can invoke `generate_openwrt_home_profile.py` for the Home payload.
The `openwrt-home` writer remains the whole-file owner; this relationship is
represented by `delegates_to`, not by a second overlapping owner.

## Delivery boundaries

1. Read the affected writer entry, then the actual implementation and workflow.
   Distinguish a marker in a maintained profile from a whole-file output. URL
   rotation and compatibility updates both delegate Home to the same generator.
   Change the baseline and household settings. Never copy gateway overrides
   back into the baseline or patch Home after rendering.
2. For node exports use the native source, collection, operator order and
   publication transaction described in the private `Sub-Store/README.md`.
   Verify the deployed transform as well as the repository version. Distinguish
   embedded front hops from client overrides. Checkpoint automated residential
   synchronization separately from manually managed fixed relays.
   For Landed provider changes follow the identity mapping in `proxy-groups` and
   check `artifact_bindings` in `Sub-Store/tools/sync_provider_urls.py`.
   Preserve the published Stash file variants and their front-hop references.
   Client identifiers and local cache names can change independently of those files.
3. Phone Files delivery uses whole Git blobs, even for a single selected file.
   Reconcile independently maintained live settings before replacing content.
   For partial changes compare the authorized fields against the deployed
   original. Pass the validated candidates and all pre-change digests to
   `run_remote` in `tools/publish_sub_store_profiles.py`. The same command
   handles Mobile and its age download, including `--only AutoMihomo.Mobile.yaml`.
   Use the exact candidate to expand aliases and encrypt. Check Files, fixed
   downloads and decrypted content before reporting success. Other single-file
   targets leave age alone. Use `--verify-only` for readback against Git.
   Retry interrupted writes with the original scope and revision. Reserve the
   standalone age helper for provisioning or repair against a matching Mobile.
   SafeMihomo has a separate installation path. Neither phone delivery nor
   the encrypted Mobile file updates a running Safe profile.
4. Gateway installation, provider refresh, OpenClash rule caches and runtime
   overlays each have their own acceptance and rollback scope. Follow
   `Mihomo/docs/usage.md` for Home. `tools/verify_home_release.py` is offline
   by default. Its sample is synthetic. Use `--since` with the actual change
   time in UTC to exclude older observations. Live reads need authorization
   and the approved gateway path for LAN artifacts.
5. Check original downloads by digest and verify client filtering before
   withdrawing dependencies. If a rollback needs a retired source, restore and
   verify that dependency first. Preserve newer manual selections and unrelated
   changes. Report unobserved device state separately. The household release
   checker does not install anything or prove on-device refresh.

## Validation contract

Use the commands already declared by the selected workflow and automation
reference. Typical checks include:

- Provider URL coverage uses `python -B Sub-Store/tools/verify_provider_urls.py
  --check-canonical-coverage` for the six sources before Home generation.
  After Home generation and before Release use `--check-consumer-coverage`
  for all seven consumers and verify Home with its owner.
- Airport DNS: its focused unit test, Stash config audit, and
  CustomRules tests/diff allowlist.
- Provider Compatibility: provider-compat tests, its diff-ownership check,
  the Home `--check`, Stash and Egern Lite audits, and generated-config tests.
- OpenWrt Home: the generator test and `generate_openwrt_home_profile.py
  --check`.
- CustomRules: builder tests, pinned compiler verification, deterministic
  double-build comparison, artifact verification, and the `auto-build` branch
  publication guard.

Validate semantics affected by the change using targeted references or the
matching domain audit. A writer check proves ownership/generation hygiene,
not policy or DNS correctness. Do not load every domain skill or run a global
audit for a single known writer. Full publication gates apply to publication,
not to documentation-only edits of this contract.
