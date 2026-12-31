---
name: proxy-groups
description: Maintain ProxyConfig provider identities and proxy/policy group definitions or membership. Rule remaps to existing groups belong to proxy-rule-policy-routing.
---

# Proxy groups

Start from the requested provider/group and its direct consumers. Resolve the active repository and skill paths; preserve UTF-8, names, order and manual settings.

## Route

- Source URL/path/collection update, add/split, rename/delete, or unfamiliar client shape: read the relevant section of [group model](references/proxyconfig-group-model.md).
- To identify live nodes, split routes or rename published leaves, follow [route identity and evidence](references/proxyconfig-group-model.md#route-identity-and-evidence). A local filter or an example is insufficient to establish availability.
- For panel order, regional probes or business menus, start with the active repository's `Operations/Maintenance/client-boundaries.md` and the [ordered group guidance](references/proxyconfig-group-model.md#ordered-groups-and-probes). Apply the current Safe/Lite and provider exceptions.
- A visible policy rename with rule consumers also needs `proxy-rule-policy-routing`; a source hostname that is a node-resolution input also needs `proxy-dns-routing`.
- A changed owned marker, derivative, writer input requiring regeneration, or publication needs `proxy-generated-config-sync`. Merely sharing a file with a writer does not.

## Work and finish

Keep source → collection → artifact → consumer identities separate. Source maintenance does not imply a visible rename. For rename/deletion trace aliases and consumers in all applicable clients before removing the old identity; for a local membership edit inspect that group and its consumers. Preserve intentional Safe/Lite differences and retained LKG data (`managed=false` is not permission to delete it).

Use repository URL tools where applicable and mask capability values. Finish the requested canonical edits and applicable regeneration, then verify changed references and client syntax. Use `scripts/audit_proxy_refs.py <repo> --target <name>` when its reference report helps; a pre-edit/full audit is optional. For renames, add `--exact` to match spelling or repeat `--kind` to filter definitions. Text hits can include comments and other consumers. Report unrelated findings separately and disclose pending generated/publication work. Routine local decisions and checks need no additional review stop.
