from __future__ import annotations

import contextlib
import hashlib
import io
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from dataclasses import replace


SKILL = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "audit_rule_policy_refs", SKILL / "scripts" / "audit_rule_policy_refs.py"
)
assert SPEC and SPEC.loader
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)


class RulePolicyAuditTests(unittest.TestCase):
    ACTIVE_PROFILES = (
        "Egern/AutoEgern.yaml", "Egern/AutoEgernLite.yaml",
        "Mihomo/AutoMihomo.Mobile.yaml", "Mihomo/AutoMihomo.OpenWrt.yaml",
        "Mihomo/SafeMihomo.yaml", "Stash/AutoStash.yaml",
    )

    def make_repo(self, repo: Path) -> None:
        for relative in self.ACTIVE_PROFILES:
            path = repo / relative
            path.parent.mkdir(exist_ok=True)
            path.write_text("rules: []\n", encoding="utf-8")

    def test_six_canonical_profiles_complete_coverage_without_loon(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary)
            self.make_repo(repo)
            payload = audit.audit(repo, [])
            self.assertEqual({item["path"] for item in payload["checked"]}, set(self.ACTIVE_PROFILES))
            self.assertEqual(payload["missing"], [])
            self.assertEqual(payload["skipped"], [])

    def test_dns_bootstrap_requires_exact_owned_host_projection(self) -> None:
        config = """dns:
  nameserver-policy:
    # BEGIN AUTO-GENERATED PROVIDER-COMPAT DNS
    # Example
    "+.example.net": [https://9.9.9.9:2443/private-path, https://dns.example.net/query]
    # END AUTO-GENERATED PROVIDER-COMPAT DNS
rules:
  # BEGIN AUTO-GENERATED PROVIDER-COMPAT EGRESS
  - IP-CIDR,9.9.9.9/32,DIRECT,no-resolve
  - DOMAIN,dns.example.net,DIRECT
  # END AUTO-GENERATED PROVIDER-COMPAT EGRESS
  - DOMAIN,example.com,DIRECT
  - MATCH,Final
"""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "Stash").mkdir()
            path = root / "Stash/AutoStash.yaml"
            path.write_text(config)
            refs = audit.extract_mihomo_rules(root, "Stash", path)
            self.assertEqual([r.bootstrap_dns for r in refs], [True, True, False, False])
            self.assertEqual(audit.classify_rule(refs[0]), (10, "HardLocal"))
            self.assertEqual(audit.provider_dns_bootstrap(path)[1], "")
            bad_configs = [
                config.replace("9.9.9.9/32", "9.9.9.0/24"),
                config.replace("9.9.9.9/32", "8.8.8.8/32"),
                config.replace("DIRECT,no-resolve", "Proxy,no-resolve"),
                config.replace(",no-resolve", ""),
                config.replace("  - DOMAIN,dns.example.net,DIRECT\n", ""),
                config.replace("  nameserver-policy:", "  unrelated:"),
                config.replace("  # END AUTO-GENERATED PROVIDER-COMPAT EGRESS", ""),
                config.replace("    # END AUTO-GENERATED PROVIDER-COMPAT DNS", "    # END AUTO-GENERATED PROVIDER-COMPAT DNS\n    # END AUTO-GENERATED PROVIDER-COMPAT DNS"),
                config.replace("rules:\n", "rules:\n  - DOMAIN,earlier.example,Proxy\n"),
            ]
            for text in bad_configs:
                path.write_text(text)
                lines, error = audit.provider_dns_bootstrap(path)
                self.assertEqual(lines, set())
                self.assertTrue(error)
                self.assertNotIn("private-path", error)
                self.assertTrue(audit.audit(root, [])["provider_dns_bootstrap_violations"])
            # Public DIRECT rules outside owned markers receive no exception.
            path.write_text("rules:\n  - IP-CIDR,9.9.9.9/32,DIRECT,no-resolve\n")
            ref = audit.extract_mihomo_rules(root, "Stash", path)[0]
            self.assertEqual(audit.classify_rule(ref), (150, "ServiceAddress"))

    def test_private_source_special_ranges_do_not_expand_inline_local_exception(self) -> None:
        for network in audit.PRIVATE_SOURCE_SPECIAL_NETWORKS:
            value = str(network)
            self.assertTrue(audit.is_reviewed_private_network(value))
            self.assertFalse(audit.is_local_network(value))
        for value in ("8.8.8.0/24", "192.31.0.0/16", "2000::/3", "0.0.0.0/0", "::/0"):
            self.assertFalse(audit.is_reviewed_private_network(value))

    def test_each_active_canonical_profile_remains_required(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary)
            self.make_repo(repo)
            for relative in self.ACTIVE_PROFILES:
                with self.subTest(profile=relative):
                    path = repo / relative
                    original = path.read_bytes()
                    path.unlink()
                    payload = audit.audit(repo, [])
                    self.assertEqual([item["path"] for item in payload["missing"]], [relative])
                    with contextlib.redirect_stdout(io.StringIO()):
                        self.assertEqual(audit.main([str(repo), "--json"]), 2)
                    path.write_bytes(original)

    def test_leftover_loon_profiles_never_enter_active_audit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary)
            self.make_repo(repo)
            before = audit.audit(repo, [])
            (repo / "Loon").mkdir()
            for relative in ("Loon/AutoLoon.conf", "Loon/AutoLoonLite.conf", "Loon/Extra.conf"):
                (repo / relative).write_bytes(b"\xff")
            after = audit.audit(repo, [])
            self.assertEqual({item["path"] for item in after["skipped"]}, {"Loon/AutoLoon.conf", "Loon/AutoLoonLite.conf"})
            self.assertTrue(all(item["reason"] == "retired-profile" for item in after["skipped"]))
            self.assertEqual({key: value for key, value in before.items() if key != "skipped"},
                             {key: value for key, value in after.items() if key != "skipped"})

    def test_raw_egern_and_needs_expansion_even_with_policy_filter(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary)
            self.make_repo(repo)
            path = repo / "Egern/AutoEgern.yaml"
            for nested_flag in ("", "            disabled: true\n"):
                path.write_text("""rules:
  - and:
      match:
        - ip_cidr:
            match: 192.0.2.4/32
            no_resolve: true
        - protocol:
            match: tcp
        - dest_port:
            match: 443,8443
""" + nested_flag + "      policy: DIRECT\n", encoding="utf-8")
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = audit.main([str(repo), "--policy", "Other", "--json"])
                self.assertEqual(code, 2)
                issue, = json.loads(output.getvalue())["unexpanded_egern_rules"]
                self.assertIn("audit_rule_sources.py", issue["reason"])
                self.assertEqual(issue["file"], "Egern/AutoEgern.yaml")
            path.write_text("rules:\n  - and:\n        disabled: true\n        policy: DIRECT\n", encoding="utf-8")
            self.assertEqual(audit.extract_egern_rules(repo, path), [])

    def test_egern_lite_unknown_policy_is_checked_and_reported(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary)
            path = repo / "Egern/AutoEgernLite.yaml"
            path.parent.mkdir()
            path.write_text("rules:\n  - domain:\n      match: fixture.invalid\n      policy: LiteGhost\n", encoding="utf-8")
            payload = audit.audit(repo, [])
            self.assertEqual([item["path"] for item in payload["checked"]], ["Egern/AutoEgernLite.yaml"])
            self.assertEqual([item["policy"] for item in payload["undefined_rule_policies"]], ["LiteGhost"])
            self.assertEqual(payload["undefined_rule_policies"][0]["file"], "Egern/AutoEgernLite.yaml")

    def test_missing_profiles_do_not_pass_and_retired_lite_is_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary)
            path = repo / "Loon/AutoLoonLite.conf"
            path.parent.mkdir()
            path.write_text("[Rule]\nFINAL,RetiredGhost\n", encoding="utf-8")
            payload = audit.audit(repo, [])
            self.assertEqual(payload["checked"], [])
            self.assertEqual(payload["rule_references"], [])
            self.assertEqual(len(payload["missing"]), 6)
            self.assertIn({"client": "Loon", "path": "Loon/AutoLoonLite.conf", "reason": "retired-profile"}, payload["skipped"])
            self.assertIn("Egern/AutoEgernLite.yaml", {item["path"] for item in payload["missing"]})
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(audit.main([str(repo), "--json"]), 2)

    def test_retired_client_directory_is_not_a_policy_consumer(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary)
            path = repo / "Surge/AutoSurge.conf"
            path.parent.mkdir()
            path.write_text("[Rule]\nFINAL,RetiredGhost\n", encoding="utf-8")
            payload = audit.audit(repo, [])
            self.assertEqual(payload["rule_references"], [])
            self.assertEqual(payload["undefined_rule_policies"], [])


    def test_loon_reads_only_active_rule_sections(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary)
            path = repo / "Loon" / "AutoLoon.conf"
            path.parent.mkdir(parents=True)
            path.write_text(
                """[Proxy Group]
Proxy = select,DIRECT

[Rule]
FINAL,Proxy

[Remote Rule]
https://example.test/Active.list, policy=Proxy, enabled=true
https://example.test/Disabled.list, policy=Ghost, enabled=false

[Plugin]
https://example.test/Plugin.plugin, policy=Ghost, enabled=true
""",
                encoding="utf-8",
            )
            refs = audit.extract_loon_rules(repo, path)
            self.assertEqual(
                [item.rule for item in refs],
                ["https://example.test/Active.list", "FINAL"],
            )
            self.assertEqual([item.policy for item in refs], ["Proxy", "Proxy"])

    def test_yaml_provider_parser_resolves_anchor_and_flow_styles(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary)
            path = repo / "Mihomo" / "Test.yaml"
            path.parent.mkdir(parents=True)
            path.write_text(
                """templates:
  rp-domain: &rp-domain
    type: http
    behavior: domain
    format: mrs

rule-providers:
  Flow: { <<: *rp-domain, url: \"https://example.test/Flow.mrs\" }
  Block:
    <<: *rp-domain
    url: \"https://example.test/Block.mrs\"
""",
                encoding="utf-8",
            )
            providers = audit.extract_yaml_provider_defs(repo, "Mihomo", path)
            self.assertEqual([item.name for item in providers], ["Flow", "Block"])
            self.assertTrue(all(item.behavior == "domain" for item in providers))
            self.assertTrue(all(item.format == "mrs" for item in providers))

    def test_github_raw_host_is_not_a_github_service_rule(self) -> None:
        item = audit.RuleRef(
            "Loon",
            "Loon/Test.conf",
            1,
            "Asian TV",
            "https://raw.githubusercontent.com/example/rules/Bahamut.list",
            "REMOTE-RULE",
            "https://raw.githubusercontent.com/example/rules/Bahamut.list, policy=Asian TV",
        )
        self.assertEqual(audit.classify_rule(item), (90, "AsianTV"))

    def test_cn_guard_requires_domestic(self) -> None:
        item = audit.RuleRef(
            "Mihomo",
            "Mihomo/Test.yaml",
            1,
            "Proxy",
            "MicrosoftCN",
            "RULE-SET",
            "- RULE-SET,MicrosoftCN,Proxy",
        )
        violations = audit.audit_cn_guards([item])
        self.assertEqual(len(violations), 1)
        self.assertIn("Domestic", violations[0].reason)

    def test_ip_path_requires_ipcidr_behavior(self) -> None:
        provider = audit.ProviderDef(
            "Mihomo",
            "Mihomo/Test.yaml",
            1,
            "TelegramIP",
            "domain",
            "mrs",
            "https://raw.githubusercontent.com/SchweppesSoda/CustomRules/refs/heads/auto-build/Mihomo/IP/Telegram.mrs",
            "TelegramIP:",
        )
        violations = audit.audit_provider_types([provider], [])
        self.assertEqual(len(violations), 1)
        self.assertIn("ipcidr", violations[0].reason)

    def test_egern_comments_do_not_change_rule_classification(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary)
            path = repo / "Egern" / "AutoEgern.yaml"
            path.parent.mkdir(parents=True)
            path.write_text(
                """rules:
  - rule_set:
      match: \"https://example.test/Domestic.list\"
      policy: Domestic
      update_interval: 86400
  # --- service IP before broad CN IP ---
  - rule_set:
      match: \"https://raw.githubusercontent.com/SchweppesSoda/CustomRules/refs/heads/auto-build/Surge/IP/Telegram.list\"
      policy: Telegram
""",
                encoding="utf-8",
            )
            refs = audit.extract_egern_rules(repo, path)
            self.assertFalse(audit.is_ip_rule(refs[0]))
            self.assertTrue(audit.is_ip_rule(refs[1]))

    def test_china_asn_is_a_cn_ip_rule(self) -> None:
        item = audit.RuleRef(
            "Loon",
            "Loon/Test.conf",
            1,
            "Domestic",
            "https://example.test/ASN.China.list",
            "REMOTE-RULE",
            "https://example.test/ASN.China.list, policy=Domestic",
        )
        self.assertEqual(audit.classify_rule(item), (160, "ChinaIP"))

    def test_inline_proxy_target_and_local_composite_are_retained(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary)
            self.make_repo(repo)
            path = repo / "Mihomo/AutoMihomo.Mobile.yaml"
            path.write_text("""proxies:
  - name: LocalFixture
    type: socks5
proxy-groups:
  - name: Final
    type: select
rules:
  - AND,((NETWORK,TCP),(DST-PORT,7443),(IP-CIDR,10.23.45.6/32,no-resolve)),LocalFixture
  - MATCH,Final
""", encoding="utf-8")
            refs = audit.extract_mihomo_rules(repo, "Mihomo", path)
            self.assertEqual(len(refs), 2)
            self.assertEqual(refs[0].policy, "LocalFixture")
            self.assertEqual(audit.classify_rule(refs[0]), (10, "HardLocal"))
            self.assertEqual(audit.audit(repo, [])["undefined_rule_policies"], [])

    def test_wan2_derivative_remains_outside_canonical_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary)
            self.make_repo(repo)
            relative = "Mihomo/AutoMihomo.OpenWrt-WAN2.yaml"
            (repo / relative).write_text("rules:\n  - MATCH,DerivativeGhost\n", encoding="utf-8")
            payload = audit.audit(repo, [])
            self.assertEqual(len(payload["checked"]), 6)
            self.assertEqual([item["path"] for item in payload["skipped"]], [relative])
            self.assertEqual(payload["undefined_rule_policies"], [])
            self.assertEqual(payload["validation_scope"]["mode"], "references-only")

    def test_mihomo_source_cidr_resolves_the_target_in_its_own_profile(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary)
            self.make_repo(repo)
            (repo / "Mihomo/AutoMihomo.Mobile.yaml").write_text(
                "proxy-groups:\n  - name: Mobile only\n", encoding="utf-8")
            (repo / "Mihomo/AutoMihomo.OpenWrt.yaml").write_text("""proxy-groups:
  - name: Device egress
    type: select
    proxies: [PASS, DIRECT]
rules:
  - SRC-IP-CIDR,192.0.2.10/32,Device egress
  - SRC-IP-CIDR,2001:db8::10/128,PASS
  - SRC-IP-CIDR,198.51.100.0/24,Mobile only
""", encoding="utf-8")
            undefined = audit.audit(repo, [])["undefined_rule_policies"]
            self.assertEqual([item["policy"] for item in undefined], ["Mobile only"])


class ArtifactContentAuditTests(unittest.TestCase):
    BASE = "https://raw.githubusercontent.com/SchweppesSoda/CustomRules/refs/heads/auto-build/"

    def ref(self, name: str, policy: str, line: int = 1, *, client: str = "Egern", file: str | None = None, kind: str | None = None) -> object:
        file = file or ("Stash/AutoStash.yaml" if client == "Stash" else "Egern/AutoEgern.yaml")
        kind = kind or ("RULE-SET" if client == "Stash" else "RULE_SET")
        return audit.RuleRef(client, file, line, policy, self.BASE + "Surge/" + name + ".list", kind, "fixture")

    def order_repo(self, root: Path, file: str = "Egern/AutoEgern.yaml") -> Path:
        path = root / "repo" / file
        path.parent.mkdir(parents=True)
        path.write_text("rules: []\n", encoding="utf-8")
        return root / "repo"

    def write_set(self, root: Path, name: str, rules: list[str], behavior: str = "classical", *, mrs: bool = False) -> None:
        list_path = root / "Surge" / (name + ".list")
        yaml_path = root / "Mihomo" / (name + ".yaml")
        for path in (list_path, yaml_path):
            path.parent.mkdir(parents=True, exist_ok=True)
        list_rules = [rule + ",no-resolve" for rule in rules] if behavior == "ipcidr" else rules
        list_path.write_text("# fixture\n" + "\n".join(list_rules) + "\n", encoding="utf-8")
        yaml_rules = rules
        if behavior == "domain":
            yaml_rules = [("+." if rule.startswith("DOMAIN-SUFFIX,") else "") + rule.split(",", 1)[1] for rule in rules]
        elif behavior == "ipcidr":
            yaml_rules = [rule.split(",", 1)[1] for rule in rules]
        yaml_path.write_text("payload:\n" + "".join("  - " + rule + "\n" for rule in yaml_rules) if rules else "payload: []\n", encoding="utf-8")
        manifest_path = root / "manifest.json"
        manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {"schema": 2, "sets": {}}
        info = {"behavior": behavior, "formats": ["yaml", "list"], "rule_count": len(rules),
            "rules_sha256": hashlib.sha256("\n".join(rules).encode()).hexdigest()}
        if name.startswith(("NonIP/", "Address/")):
            prefix, original = name.split("/", 1)
            info["partition"] = {"source": original, "part": "non_ip" if prefix == "NonIP" else "address", "clients": ["Egern"]}
        if mrs:
            info["formats"].append("mrs")
            info["mrs_behavior"] = behavior
            yaml_path.with_suffix(".mrs").write_bytes(b"fixture-mrs-verified-by-separate-build-gate")
        manifest["sets"][name] = info
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    def test_claude_ip_policy_does_not_reenter_ai_finance_segment(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = self.order_repo(Path(temporary))
            refs = [self.ref("AI", "AI Suite", 1), self.ref("AppleIntelligence", "AI Suite", 2),
                self.ref("Classical/PayPal", "Proxy", 3), self.ref("Banking", "Proxy", 4),
                self.ref("Crypto", "Proxy", 5), self.ref("IP/Claude", "AI Suite", 6)]
            self.assertEqual(audit.classify_rule(refs[-1]), (150, "ClaudeIP"))
            self.assertEqual(audit.logical_service(refs[-1]), "ClaudeIP")
            self.assertEqual(audit.audit_finance_order(repo, refs), [])
            for name in ("ClaudeIP", "Custom-Claude-IP"):
                item = replace(refs[-1], rule=name, source="", kind="RULE-SET")
                self.assertTrue(audit.is_ip_rule(item))
                self.assertNotEqual(audit.logical_service(item), "AI Suite")

    def test_true_finance_interruption_still_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = self.order_repo(Path(temporary))
            refs = [self.ref("AI", "AI Suite", 1), self.ref("PayPal", "Proxy", 2),
                self.ref("Banking", "Proxy", 3), self.ref("Unlisted", "Proxy", 4), self.ref("Crypto", "Proxy", 5)]
            self.assertEqual(len(audit.audit_finance_order(repo, refs)), 1)

    def test_optional_hk_bank_precedes_generic_bank_even_with_a_shared_policy(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = self.order_repo(Path(temporary))
            ai, paypal, bank, crypto = [self.ref(name, policy, line) for line, (name, policy) in enumerate(
                [("AI", "AI Suite"), ("PayPal", "Proxy"), ("Banking", "Proxy"), ("Crypto", "Proxy")], 1)]
            self.assertFalse(audit.audit_finance_order(repo, [ai, paypal, bank, crypto]))
            hk = self.ref("Banking/HongKongMacau", "Proxy", 3)
            for special in (hk, self.ref("Classical/Banking/HongKongMacau", "Banking"),
                            replace(hk, rule="Custom-Banking-HK", kind="RULE-SET"),
                            replace(hk, rule="Alias", source=self.BASE + "Mihomo/Banking/HongKongMacau.mrs")):
                self.assertEqual(audit.logical_service(special), "Banking HK")
                valid = [ai, paypal, special, bank, crypto]
                self.assertFalse(audit.audit_finance_order(repo, valid))
                self.assertFalse(audit.audit_canonical_order(repo, valid))
                for invalid in ([ai, paypal, bank, special, crypto], [ai, paypal, special, crypto],
                                [ai, paypal, special, special, bank, crypto],
                                [ai, paypal, special, self.ref("Other", "Proxy"), bank, crypto]):
                    self.assertTrue(audit.audit_finance_order(repo, invalid))
                self.assertTrue(audit.audit_canonical_order(repo, [bank, special]))
            self.assertEqual(audit.logical_service(replace(bank, policy="Banking HK")), "Banking")

    def test_retired_direct_urls_fail_even_with_old_snapshots_and_no_migration_markers(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ("Classical/Special", "Classical/DirectCompatibility"):
                self.write_set(root, name, ["DOMAIN,example.invalid"])
                ref = self.ref(name, "DIRECT")
                provider = audit.ProviderDef("Mihomo", "Mihomo/AutoMihomo.Mobile.yaml", 1, "Alias",
                    "classical", "yaml", self.BASE + "Mihomo/" + name + ".yaml", "fixture")
                self.assertTrue(audit.audit_provider_types([provider], []))
                alias = replace(ref, file=provider.file, client="Mihomo", rule=provider.name,
                                kind="RULE-SET", source=provider.url, behavior="classical", format="yaml")
                for item in (ref, alias):
                    self.assertTrue(audit.audit_provider_types([], [item]))
                    _, _, incomplete, violations = audit.audit_artifact_contents([item], root)
                    self.assertFalse(incomplete)
                    self.assertIn("retired", violations[0].reason)
                self.assertTrue(audit.load_artifact_rules(root / "Surge" / (name + ".list")))
            self.assertFalse(audit.audit_provider_types([], [self.ref("Classical/SpecialService", "DIRECT")]))
            self.assertIsNone(audit.parse_yaml_name("  server-name: other"))

    def test_download_and_calling_precedence_and_process_scope(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            file = "Mihomo/AutoMihomo.Mobile.yaml"
            repo = self.order_repo(root, file)
            def provider(name, target, line, suffix=".mrs"):
                return audit.RuleRef("Mihomo", file, line, target, f"Source{line}", "RULE-SET",
                                     "fixture", source=self.BASE + "Mihomo/" + name + suffix)
            private = provider("Classical/Private", "DIRECT", 1, ".yaml")
            process = provider("Classical/PTDownload", "PT Download", 2, ".yaml")
            pt = provider("PT", "PT", 3)
            calling = provider("WiFiCalling", "Wi-Fi Calling", 4)
            manual = provider("MyDirect", "MyDirect", 5, ".yaml")
            refs = [private, process, pt, calling, manual]
            self.assertFalse(audit.audit_provider_types([], refs))
            self.assertFalse(audit.audit_canonical_order(repo, refs))
            for i in range(len(refs) - 1):
                swapped = refs[:]
                swapped[i:i+2] = reversed(swapped[i:i+2])
                self.assertTrue(audit.audit_canonical_order(repo, swapped), i)
            for bad in ([pt, calling], [process, pt], [process, pt, pt, calling],
                        [replace(process, policy="Proxy"), pt, calling],
                        [process, pt, replace(calling, source=pt.source)],
                        [*refs, self.ref("Classical/DirectCompatibility", "DIRECT", client="Mihomo", file=file)]):
                self.assertTrue(audit.audit_provider_types([], bad))
            for name in ("Mihomo/AutoMihomo.OpenWrt.yaml", "Mihomo/SafeMihomo.yaml"):
                profile = [replace(r, file=name) for r in refs]
                self.assertTrue(audit.audit_provider_types([], profile))
                self.assertEqual(bool(audit.audit_provider_types([], profile[2:])), name == audit.SAFE_PROFILE)
                if name == audit.SAFE_PROFILE:
                    self.assertFalse(audit.audit_provider_types([], [profile[0], profile[-1]]))
                    for forbidden in profile[1:4]:
                        self.assertTrue(audit.audit_provider_types([], [forbidden]))

    def test_download_provider_rejects_domain_and_wildcard_even_after_a_valid_process(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            name = "Classical/PTDownload"
            proc = audit.RuleRef("Mihomo", "Mihomo/AutoMihomo.Mobile.yaml", 1, "PT Download",
                "Custom-PTDownload", "RULE-SET", "fixture",
                source=self.BASE + "Mihomo/" + name + ".yaml", behavior="classical", format="yaml")
            for last, valid in (("PROCESS-NAME,WebTorrent Helper", True),
                                ("DOMAIN,tracker.invalid", False), ("PROCESS-NAME,*torrent*", False),
                                ("PROCESS-NAME,client.exe,Proxy", False)):
                self.write_set(root, name, ["PROCESS-NAME,client.exe", last])
                _, _, incomplete, violations = audit.audit_artifact_contents([proc], root)
                self.assertFalse(incomplete)
                self.assertEqual(bool(violations), not valid, last)
            self.write_set(root, "PT", ["PROCESS-NAME,client.exe"])
            self.assertTrue(audit.audit_artifact_contents([self.ref("PT", "PT")], root)[3])

    def test_public_tracker_boundary_and_shared_pt_target_on_every_profile(self) -> None:
        for file, client in audit.ORDER_FILES.items():
            with self.subTest(file=file), tempfile.TemporaryDirectory() as temporary:
                repo = self.order_repo(Path(temporary), file)
                def service(name, policy, alias="", ip=False):
                    if client == "Egern":
                        return self.ref(name, policy, file=file)
                    return audit.RuleRef(client, file, 1, policy, alias, "RULE-SET", "fixture",
                        source=self.BASE + "Mihomo/" + name + ".mrs",
                        behavior="ipcidr" if ip else "domain", format="mrs")
                pt = service("PT", "PT", "Custom-PT")
                early = [pt, service("WiFiCalling", "Wi-Fi Calling", "Custom-WiFiCalling")]
                if file in audit.PROCESS_PROFILES:
                    early.insert(0, replace(pt, rule="Custom-PTDownload", policy="PT Download",
                        source=self.BASE + "Mihomo/Classical/PTDownload.yaml", behavior="classical", format="yaml"))
                china = service("NonIP/Classical/China" if client == "Egern" else "China", "Domestic",
                                "China" if "Safe" in file else "Meta-CN")
                public = service("PublicTracker", "PT", "Custom-PublicTracker")
                ip = service("IP/Claude", "Anthropic", "Custom-Claude-IP", ip=True)
                other = service("Unclassified", "Proxy", "Other")
                if file == audit.SAFE_PROFILE:
                    self.assertFalse(audit.audit_public_tracker_order(repo, [china, ip]))
                    for block in ([china, public, ip], [china, other, ip], [ip, china], [ip],
                                  [replace(china, policy="Proxy"), ip]):
                        self.assertTrue(audit.audit_public_tracker_order(repo, list(block)))
                    for item in [public, replace(public, policy="Proxy"),
                                 service("Banking/HongKongMacau", "Proxy", "Custom-Banking-HK")]:
                        self.assertTrue(audit.audit_early_services([china, item, ip]))
                    continue
                refs = [*early, china, public, ip]
                self.assertFalse(audit.audit_early_services(refs))
                self.assertFalse(audit.audit_public_tracker_order(repo, refs))
                self.assertFalse(audit.audit_canonical_order(repo, refs))
                for block in ([china, ip], [china, public, public, ip], [public, china, ip],
                              [china, public, other, ip], [china, ip, public]):
                    self.assertTrue(audit.audit_public_tracker_order(repo, [*early, *block]))
                self.assertTrue(audit.audit_canonical_order(repo, [*early, public, china, ip]))
                self.assertTrue(audit.audit_canonical_order(repo, [*early, china, ip, public]))
                remote = public.source or public.rule
                def substitute(url):
                    return replace(public, rule=url) if client == "Egern" else replace(public, source=url)
                for bad in (replace(public, policy="Proxy"), replace(public, rule="Other"),
                            substitute(remote.replace("auto-build", "main")),
                            substitute(remote.replace("raw.githubusercontent.com", "mirror.invalid")),
                            substitute(remote.replace("PublicTracker", "Other")),
                            substitute(remote.split(".list")[0].split(".mrs")[0] + ".yaml")):
                    self.assertTrue(audit.audit_early_services([*early, bad]))
                    self.assertTrue(audit.audit_public_tracker_order(repo, [*early, china, bad, ip]))

    def test_public_tracker_content_is_exact_in_list_and_mrs_companion(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            egern = self.ref("PublicTracker", "PT")
            mrs = audit.RuleRef("Stash", "Stash/AutoStash.yaml", 1, "PT", "Custom-PublicTracker",
                "RULE-SET", "fixture", source=self.BASE + "Mihomo/PublicTracker.mrs", behavior="domain", format="mrs")
            for rule, valid in (("DOMAIN,public.example", True), ("DOMAIN-SUFFIX,public.example", False),
                                ("DOMAIN,*.example", False), ("DOMAIN,192.0.2.1", False),
                                ("DOMAIN,local", False), ("DOMAIN,UPPER.example", False)):
                self.write_set(root, "PublicTracker", ["DOMAIN,example.invalid", rule], behavior="domain", mrs=True)
                _, checked, incomplete, violations = audit.audit_artifact_contents([egern, mrs], root)
                self.assertFalse(incomplete)
                self.assertEqual(len(checked), 2)
                self.assertEqual(len(violations), 0 if valid else 2, rule)
            for rule in ("DOMAIN-KEYWORD,tracker", "PROCESS-NAME,fixture", "DOMAIN,tracker.invalid:443"):
                self.write_set(root, "PublicTracker", [rule])
                _, _, incomplete, violations = audit.audit_artifact_contents([egern], root)
                self.assertTrue(incomplete or violations, rule)

    def test_calling_source_is_limited_to_exact_carrier_gateways(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            wifi = self.ref("WiFiCalling", "Wi-Fi Calling")
            host = "epdg.epc.mnc001.mcc454.pub.3gppnetwork.org"
            for rule, valid in ((f"DOMAIN,{host}", True), (f"DOMAIN-SUFFIX,{host}", False),
                                ("DOMAIN,epdg.epc.mnc000.mcc460.pub.3gppnetwork.org", False),
                                ("DOMAIN,epdg.epc.mnc099.mcc461.pub.3gppnetwork.org", False),
                                ("DOMAIN,epdg.epc.mnc460.mcc310.pub.3gppnetwork.org", True),
                                ("DOMAIN-SUFFIX,3gppnetwork.org", False), ("DOMAIN,example.invalid", False)):
                self.write_set(root, "WiFiCalling", [rule], behavior="domain")
                _, _, incomplete, violations = audit.audit_artifact_contents([wifi], root)
                self.assertFalse(incomplete)
                self.assertEqual(bool(violations), not valid, rule)

    def test_game_selectors_are_scoped_by_profile_and_source(self) -> None:
        pt = self.ref("PT", "PT")
        wifi = self.ref("WiFiCalling", "Wi-Fi Calling")
        old = [self.ref("SteamCN", "Domestic"), self.ref("GameDownloadCN", "Domestic")]
        lite = [replace(item, file="Egern/AutoEgernLite.yaml") for item in [pt, wifi, *old]]
        steam = self.ref("SteamCN", "Steam CN")
        game = self.ref("GameDownloadCN", "Game Download CN")
        self.assertTrue(audit.audit_cn_guards(old))
        self.assertFalse(audit.audit_cn_guards([pt, wifi, steam, game, *lite]))
        self.assertFalse(audit.audit_provider_types([], [pt, wifi, steam, game, *lite]))
        for bad in ([pt, wifi, *old], [steam, old[1]], [replace(steam, policy="Proxy")],
                    [replace(game, policy="Steam CN")], [self.ref("Steam", "Steam CN")],
                    [replace(steam, file=lite[0].file)], [self.ref("MicrosoftCN", "Steam CN")]):
            self.assertTrue(audit.audit_cn_guards(bad))

    def test_game_overrides_precede_microsoft_cn_even_without_pt(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repo = self.order_repo(root)
            lite = "Egern/AutoEgernLite.yaml"
            (repo / lite).touch()
            pt = self.ref("PT", "PT")
            games = [self.ref("SteamCN", "Steam CN"), self.ref("GameDownloadCN", "Game Download CN")]
            ms = self.ref("MicrosoftCN", "Domestic")
            fcm = self.ref("GoogleFCM", "Google FCM")
            current = [pt, *games, ms, fcm]
            lite_games = [replace(item, policy="Domestic", file=lite) for item in games]
            lite_late = [replace(ms, file=lite), replace(fcm, file=lite), *lite_games]
            self.assertTrue(audit.audit_canonical_order(repo, current + lite_late))
            self.assertFalse(audit.audit_canonical_order(repo, [replace(pt, file=lite), *lite_games, *lite_late[:2]]))
            for bad in ([pt, ms, *games, fcm], [pt, *reversed(games), ms],
                        [replace(pt, file=lite), *lite_late]):
                self.assertTrue(audit.audit_canonical_order(repo, bad))

    def test_lite_regional_order_uses_source_even_with_shared_targets(self) -> None:
        lite = "Egern/AutoEgernLite.yaml"
        with tempfile.TemporaryDirectory() as temporary:
            repo = self.order_repo(Path(temporary), lite)
            asia = self.ref("NonIP/Policy/Classical/AsianTV", "Proxy", 1, file=lite)
            world = self.ref("Policy/Classical/GlobalTV", "Proxy", 2, file=lite)
            mainland = self.ref("NonIP/Policy/Classical/CNMainlandTV", "DIRECT", 3, file=lite)
            ip = self.ref("Address/Policy/Classical/CNMainlandTV", "DIRECT", 4, file=lite)
            self.assertFalse(audit.audit_canonical_order(repo, [asia, world, mainland, ip]))
            self.assertTrue(audit.audit_canonical_order(repo, [world, asia, mainland, ip]))
            self.assertTrue(audit.audit_canonical_order(repo, [asia, mainland, world, ip]))
            self.assertEqual(audit.classify_rule(ip), (150, "ServiceAddress"))
            self.assertIsNone(audit.classify_rule(self.ref("OtherAsianTV", "Proxy", file=lite)))

    def test_full_and_safe_consumers_keep_their_own_subsequences(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repo = self.order_repo(root)
            names = [("PT", "PT"), ("AI", "AI Suite"),
                     ("PayPal", "Proxy"), ("Banking/HongKongMacau", "Banking HK"),
                     ("Banking", "Banking"), ("Crypto", "Crypto"), ("ProxyGlobal", "Proxy")]
            refs = []
            for index, (name, policy) in enumerate(names, 1):
                self.write_set(root, name, [f"DOMAIN,host{index}.invalid"])
                refs.append(self.ref(name, policy, index))
            expanded, checked, incomplete, violations = audit.audit_artifact_contents(refs, root)
            self.assertEqual(len(checked), len(refs))
            self.assertFalse(incomplete or violations)
            self.assertFalse(audit.audit_finance_order(repo, refs))
            self.assertFalse(audit.audit_canonical_order(repo, expanded))
            safe = "Mihomo/SafeMihomo.yaml"
            self.order_repo(root, safe)
            reduced = [replace(ref, file=safe, client="Mihomo") for ref in (refs[1], refs[-1])]
            self.assertFalse(audit.audit_finance_order(repo, refs + reduced))
            self.assertFalse(audit.audit_canonical_order(repo, refs + reduced))

    def test_unknown_non_address_identity_and_geosite_cannot_follow_ip(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repo = self.order_repo(root)
            ip = self.ref("IP/Claude", "AI Suite", 1)
            for kind, policy in (("DOMAIN", "DIRECT"), ("DOMAIN-SUFFIX", "FixtureGroup"), ("GEOSITE", "FixtureGroup")):
                with self.subTest(kind=kind):
                    domain = audit.RuleRef("Egern", "Egern/AutoEgern.yaml", 2, policy, "unlisted.fixture.invalid", kind, "fixture")
                    self.assertIsNone(audit.classify_rule(domain))
                    self.assertTrue(audit.audit_canonical_order(repo, [ip, domain]))
            provider = self.ref("NonIP/Classical/Unlisted", "FixtureGroup", 2)
            self.write_set(root, "IP/Claude", ["IP-CIDR,8.8.8.0/24"], "ipcidr")
            self.write_set(root, "NonIP/Classical/Unlisted", ["DOMAIN,unlisted.fixture.invalid"])
            expanded, _, incomplete, violations = audit.audit_artifact_contents([ip, provider], root)
            self.assertEqual((incomplete, violations), ([], []))
            self.assertTrue(audit.audit_canonical_order(repo, expanded))

    def test_mihomo_source_cidr_keeps_destination_order_and_final_checks(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            file = "Mihomo/AutoMihomo.OpenWrt.yaml"
            repo = self.order_repo(root, file)
            path = repo / file
            path.write_text("""rules:
  - SRC-IP-CIDR,192.0.2.10/32,PayPal
  - DOMAIN,ai.example,AI Suite
  - DOMAIN,paypal.example,PayPal
  - DOMAIN,banking.example,Banking
  - DOMAIN,crypto.example,Crypto
  - IP-CIDR,203.0.113.0/24,Proxy
  - src-ip-cidr,2001:db8::42/64,AI Suite
  - SRC-IP-CIDR,198.51.100.64/26,MicrosoftCN
  - MATCH,Final
""", encoding="utf-8")
            (root / "manifest.json").write_text('{"schema":2,"sets":{}}', encoding="utf-8")
            refs = audit.extract_mihomo_rules(repo, "Mihomo", path)
            expanded, _, incomplete, violations = audit.audit_artifact_contents(refs, root)
            self.assertEqual((expanded, incomplete, violations), (refs, [], []))
            self.assertEqual(audit.audit_finance_order(repo, refs), [])
            self.assertEqual(audit.audit_cn_guards(refs), [])
            self.assertEqual(audit.audit_canonical_order(repo, expanded), [])
            self.assertTrue(audit.audit_canonical_order(repo, [*expanded, expanded[0]]))

    def test_source_cidr_rejects_invalid_prefixes_and_unsupported_inline_forms(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "manifest.json").write_text('{"schema":2,"sets":{}}', encoding="utf-8")
            ref = audit.RuleRef("Mihomo", "Mihomo/AutoMihomo.OpenWrt.yaml", 1, "DIRECT",
                                "192.0.2.10/32", "SRC-IP-CIDR", "fixture")
            for value in ("", "not-an-ip/24", "192.0.2.10", "192.0.2.10/33", "192.0.2.10/032",
                          "192.0.2.10/255.255.255.0", "2001:db8::1/129", "fe80::1%eth0/64"):
                with self.subTest(value=value):
                    _, _, incomplete, _ = audit.audit_artifact_contents([replace(ref, rule=value)], root)
                    self.assertIn("invalid SRC-IP-CIDR prefix", [item.reason for item in incomplete])
            for other in (replace(ref, client="Stash"), replace(ref, kind="SRC_IP_CIDR")):
                with self.subTest(client=other.client, kind=other.kind):
                    _, _, incomplete, _ = audit.audit_artifact_contents([other], root)
                    self.assertTrue(any("unsupported active inline type" in item.reason for item in incomplete))

    def test_mixed_classical_early_address_cannot_hide_in_business_provider(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repo = self.order_repo(root)
            self.write_set(root, "Classical/Telegram", ["DOMAIN,chat.fixture.invalid", "IP-CIDR,8.8.8.0/24", "USER-AGENT,FixtureAgent*"])
            self.write_set(root, "Apple", ["DOMAIN,apple.fixture.invalid"])
            refs = [self.ref("Classical/Telegram", "Telegram", 1), self.ref("Apple", "Apple", 2)]
            self.assertEqual(audit.audit_canonical_order(repo, refs), [])
            expanded, _, incomplete, violations = audit.audit_artifact_contents(refs, root)
            self.assertEqual(incomplete, [])
            self.assertTrue(any("non-address block" in item.reason for item in violations))
            self.assertTrue(audit.audit_canonical_order(repo, expanded))

    def test_partition_content_type_contract_is_observed_not_inferred_from_path(self) -> None:
        cases = {
            "Address/Classical/Telegram": ["DOMAIN,hidden.fixture.invalid"],
            "NonIP/Classical/Telegram": ["IP-ASN,64512"],
        }
        for name, rules in cases.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                self.write_set(root, name, rules)
                _, _, incomplete, violations = audit.audit_artifact_contents([self.ref(name, "Telegram")], root)
                self.assertEqual(incomplete, [])
                self.assertTrue(violations)

    def test_non_ip_kinds_and_asn_remain_literal_and_lossless(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            rules = ["DOMAIN,fixture.invalid", "DOMAIN-SUFFIX,suffix.invalid", "DOMAIN-KEYWORD,fixture",
                "DOMAIN-WILDCARD,*.fixture.invalid", "USER-AGENT,Fixture%20Agent*",
                "PROCESS-NAME,fixture-process", "URL-REGEX,^https://fixture.invalid/.*"]
            self.write_set(root, "NonIP/Classical/OpenAI", rules)
            path = root / "Surge/NonIP/Classical/OpenAI.list"
            self.assertEqual([item.canonical for item in audit.load_artifact_rules(path)], rules)
            _, checked, incomplete, violations = audit.audit_artifact_contents([self.ref("NonIP/Classical/OpenAI", "Proxy")], root)
            self.assertEqual((incomplete, violations), ([], []))
            self.assertEqual(checked[0]["rule_count"], len(rules))
            self.write_set(root, "Address/Classical/FixtureService", ["IP-ASN,64512 // fixture, annotation"])
            item = self.ref("Address/Classical/FixtureService", "Domestic")
            self.assertEqual(audit.classify_rule(item), (150, "ServiceAddress"))
            _, _, incomplete, violations = audit.audit_artifact_contents([item], root)
            self.assertEqual((incomplete, violations), ([], []))

    def test_broad_proxy_and_cn_address_paths_keep_tail_order(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = self.order_repo(Path(temporary))
            service = self.ref("Address/Classical/FixtureService", "Domestic", 1)
            proxy = self.ref("IP/Proxy", "Proxy", 2)
            china = self.ref("Address/Classical/China", "Domestic", 3)
            self.assertEqual(audit.classify_rule(proxy), (157, "ProxyIP"))
            self.assertEqual(audit.classify_rule(china), (160, "ChinaIP"))
            self.assertEqual(audit.audit_canonical_order(repo, [service, proxy, china]), [])
            self.assertTrue(audit.audit_canonical_order(repo, [china, service, proxy]))
            self.assertTrue(audit.audit_canonical_order(repo, [proxy, service, china]))
            self.assertEqual(audit.classify_rule(self.ref("Address/Classical/Unlisted", "Google FCM")), (150, "ServiceAddress"))

    def test_known_address_subsequence_is_retained_without_inventing_new_service_order(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = self.order_repo(Path(temporary))
            refs = [self.ref("IP/Claude", "AI Suite", 1), self.ref("Address/Classical/Apple", "Apple", 2),
                self.ref("IP/ApplePush", "Apple Push", 3), self.ref("Address/Classical/FixtureService", "Domestic", 4),
                self.ref("IP/Telegram", "Telegram", 5)]
            self.assertEqual(audit.audit_canonical_order(repo, refs), [])
            self.assertTrue(audit.audit_canonical_order(repo, [refs[-1], *refs[:-1]]))

    def test_private_address_exception_excludes_retired_special(self) -> None:
        cases = (
            ("Classical/Private", "IP-CIDR,10.0.0.0/8,no-resolve", "Egern/AutoEgern.yaml", False),
            ("Classical/Private", "IP-CIDR,8.8.8.0/24", "Egern/AutoEgern.yaml", True),
            ("Classical/Private", "IP-ASN,64512", "Egern/AutoEgern.yaml", True),
            ("Classical/Special", "IP-CIDR,100.64.0.0/10,no-resolve", "Egern/AutoEgern.yaml", True),
            ("Classical/Special", "IP-CIDR,100.64.0.0/11", "Egern/AutoEgern.yaml", True),
            ("Classical/Special", "IP-CIDR,8.8.8.0/24", "Egern/AutoEgern.yaml", True),
            ("Classical/Special", "IP-CIDR,100.64.0.0/10", "Egern/AutoEgernLite.yaml", True),
            ("Classical/UnreviewedPrivate", "IP-CIDR,8.8.8.0/24", "Egern/AutoEgern.yaml", True),
        )
        for name, rule, file, should_fail in cases:
            with self.subTest(name=name, rule=rule, file=file), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                self.write_set(root, name, [rule])
                _, _, incomplete, violations = audit.audit_artifact_contents([self.ref(name, "DIRECT", file=file)], root)
                self.assertEqual(incomplete, [])
                self.assertEqual(bool(violations), should_fail)
        arbitrary = audit.RuleRef("Mihomo", "Mihomo/AutoMihomo.Mobile.yaml", 1, "DIRECT", "8.8.8.0/24", "IP-CIDR", "fixture")
        self.assertEqual(audit.classify_rule(arbitrary), (150, "ServiceAddress"))

    def test_httpdns_snapshot_exception_requires_exact_identity_source_and_policy(self) -> None:
        root_url = "https://raw.githubusercontent.com/SchweppesSoda/CustomRules/main/Stash/Rules/"
        self.assertEqual(audit.HTTPDNS_SOURCES, {
            "Stash-HTTPDNS-Block": root_url + "HTTPDNS.Block.list",
            "Stash-HTTPDNS-Loon-Extra": root_url + "HTTPDNS.Loon-Extra.list",
        })
        for name, url in audit.HTTPDNS_SOURCES.items():
            with self.subTest(provider=name), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / "manifest.json").write_text('{"schema":2,"sets":{}}', encoding="utf-8")
                path = root / "httpdns.list"
                path.write_text("DOMAIN,dns.fixture.invalid\nIP-CIDR,8.8.8.0/24,no-resolve\nURL-REGEX,^https://dns.fixture.invalid/.*\n", encoding="utf-8")
                mapping = root / "external.json"
                info = {"path": path.name, "format": "text", "behavior": "classical", "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
                mapping.write_text(json.dumps({"schema": 1, "artifacts": {url: info}}), encoding="utf-8")
                ref = audit.RuleRef("Stash", "Stash/AutoStash.yaml", 1, "HTTPDNS", name, "RULE-SET", "fixture", source=url, behavior="classical", format="text")
                _, checked, incomplete, violations = audit.audit_artifact_contents([ref], root, mapping)
                self.assertEqual((incomplete, violations), ([], []))
                self.assertEqual(audit.classify_rule(replace(ref, content_kind="IP-CIDR")), (31, "HTTPDNS"))
                self.assertEqual(checked[0]["text_sha256"], info["sha256"])
                for altered in (replace(ref, rule="UnreviewedHTTPDNS"), replace(ref, policy="Proxy"), replace(ref, client="Mihomo")):
                    _, _, incomplete, violations = audit.audit_artifact_contents([altered], root, mapping)
                    self.assertEqual(incomplete, [])
                    self.assertTrue(violations)
                _, _, incomplete, _ = audit.audit_artifact_contents([replace(ref, source="https://unknown.invalid/httpdns.list")], root, mapping)
                self.assertTrue(incomplete)
                _, _, incomplete, _ = audit.audit_artifact_contents([ref], root)
                self.assertTrue(incomplete)
                info["sha256"] = "0" * 64
                mapping.write_text(json.dumps({"schema": 1, "artifacts": {url: info}}), encoding="utf-8")
                _, _, incomplete, violations = audit.audit_artifact_contents([ref], root, mapping)
                self.assertEqual(incomplete, [])
                self.assertTrue(violations)
                path.write_text("# fixture upstream unavailable\n", encoding="utf-8")
                info["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
                mapping.write_text(json.dumps({"schema": 1, "artifacts": {url: info}}), encoding="utf-8")
                _, _, incomplete, _ = audit.audit_artifact_contents([ref], root, mapping)
                self.assertTrue(incomplete)

    def test_only_manifest_declared_partition_empty_sides_are_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            name = "Address/Classical/OpenAI"
            self.write_set(root, name, [])
            _, checked, incomplete, violations = audit.audit_artifact_contents([self.ref(name, "AI Suite")], root)
            self.assertEqual((incomplete, violations), ([], []))
            self.assertEqual(checked[0]["rule_count"], 0)
            manifest_path = root / "manifest.json"
            manifest = json.loads(manifest_path.read_text())
            manifest["sets"][name].pop("partition")
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            _, _, incomplete, _ = audit.audit_artifact_contents([self.ref(name, "AI Suite")], root)
            self.assertTrue(incomplete)
            self.write_set(root, "Classical/OpenAI", [])
            _, _, incomplete, _ = audit.audit_artifact_contents([self.ref("Classical/OpenAI", "AI Suite")], root)
            self.assertTrue(incomplete)

    def test_unknown_or_compound_artifact_syntax_is_incomplete(self) -> None:
        for rule in ("UNKNOWN,fixture", "AND,((DOMAIN,fixture.invalid),(IP-CIDR,8.8.8.0/24))",
                     "SRC-IP-CIDR,192.0.2.10/32"):
            with self.subTest(rule=rule), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                self.write_set(root, "NonIP/Classical/OpenAI", [rule])
                _, _, incomplete, _ = audit.audit_artifact_contents([self.ref("NonIP/Classical/OpenAI", "AI Suite")], root)
                self.assertTrue(incomplete)

    def test_generated_branch_must_match_local_artifact_branch(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.write_set(root, "AI", ["DOMAIN,fixture.invalid"])
            for branch in ("main", "refs/heads/main", "master", "refs/heads/master", "refs/tags/frozen", "refs/heads/unreviewed"):
                with self.subTest(branch=branch):
                    url = f"https://raw.githubusercontent.com/SchweppesSoda/CustomRules/{branch}/Surge/AI.list"
                    item = replace(self.ref("AI", "AI Suite"), rule=url)
                    _, _, incomplete, _ = audit.audit_artifact_contents([item], root)
                    self.assertTrue(incomplete)
                    self.assertTrue(audit.audit_provider_types([], [item]))

    def test_missing_artifact_and_mrs_text_companion_are_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.write_set(root, "IP/Claude", ["IP-CIDR,8.8.8.0/24"], "ipcidr", mrs=True)
            ref = audit.RuleRef("Mihomo", "Mihomo/AutoMihomo.Mobile.yaml", 1, "AI Suite", "ClaudeIP", "RULE-SET", "fixture", source=self.BASE + "Mihomo/IP/Claude.mrs", behavior="ipcidr")
            _, _, incomplete, violations = audit.audit_artifact_contents([ref], root)
            self.assertEqual((incomplete, violations), ([], []))
            (root / "Mihomo/IP/Claude.yaml").unlink()
            _, _, incomplete, _ = audit.audit_artifact_contents([ref], root)
            self.assertTrue(incomplete)
            _, _, incomplete, _ = audit.audit_artifact_contents([self.ref("Absent", "Proxy")], root)
            self.assertTrue(incomplete)

    def test_yaml_behavior_and_format_must_match_encoding_not_only_member_kinds(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.write_set(root, "MyDirect", ["DOMAIN-SUFFIX,fixture.invalid"])
            ref = audit.RuleRef("Mihomo", "Mihomo/AutoMihomo.Mobile.yaml", 1, "MyDirect", "MyDirect", "RULE-SET", "fixture", source=self.BASE + "Mihomo/MyDirect.yaml", behavior="classical", format="yaml")
            _, _, incomplete, violations = audit.audit_artifact_contents([ref], root)
            self.assertEqual((incomplete, violations), ([], []))
            for altered in (replace(ref, behavior="domain"), replace(ref, format="text")):
                _, _, incomplete, violations = audit.audit_artifact_contents([altered], root)
                self.assertEqual(incomplete, [])
                self.assertTrue(violations)

    def test_egern_domain_transport_keeps_order_and_fails_closed(self) -> None:
        expr = "((DOMAIN,host.lab.invalid),(NETWORK,TCP),(DST-PORT,443))"
        rule = audit.RuleRef("Egern", "Egern/AutoEgern.yaml", 2, "Fixture", expr, "AND", "fixture")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "Egern").mkdir()
            (root / rule.file).touch()
            (root / "manifest.json").write_text('{"schema":2,"sets":{}}', encoding="utf-8")
            for proto in ("TCP", "UDP"):
                good = replace(rule, rule=expr.replace("TCP", proto))
                expanded, _, incomplete, violations = audit.audit_artifact_contents([good], root)
                self.assertEqual((expanded, incomplete, violations), ([good], [], []))
                self.assertFalse(audit.is_local_composite(good))
                address = replace(rule, kind="IP-CIDR", rule="8.8.8.0/24", line=1)
                self.assertTrue(audit.audit_canonical_order(root, [address, good]))
            for wrong in ("", expr.replace("TCP", "TLS"), expr.replace("443", "65536"),
                          expr.replace("443", "0"), expr.replace("443", "443,80"),
                          expr.replace("host", "*"), expr.replace("host", "-bad"),
                          expr.replace("host.lab.invalid", "192.0.2.1"),
                          expr.replace(",(NETWORK,TCP)", ""), expr.replace("DOMAIN", "DOMAIN-SUFFIX"),
                          expr.replace("(NETWORK,TCP)", "(OR,(NETWORK,TCP))")):
                with self.subTest(wrong=wrong):
                    _, _, incomplete, _ = audit.audit_artifact_contents([replace(rule, rule=wrong)], root)
                    self.assertTrue(incomplete)
            self.assertFalse(audit.is_egern_domain_transport(replace(rule, client="Mihomo")))

    def test_local_composite_exception_requires_supported_leaves_and_only_local_addresses(self) -> None:
        safe = audit.RuleRef("Mihomo", "Mihomo/AutoMihomo.Mobile.yaml", 1, "FixtureGroup",
            "((NETWORK,TCP),(DST-PORT,7443),(IP-CIDR,10.23.45.6/32,no-resolve))", "AND", "fixture")
        self.assertTrue(audit.is_local_composite(safe))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "manifest.json").write_text('{"schema":2,"sets":{}}', encoding="utf-8")
            for expression in (
                "((NETWORK,TCP),(DST-PORT,7443),(IP-CIDR,8.8.8.0/24))",
                "((NETWORK,TCP),(IP-CIDR,10.0.0.0/8),(IP-CIDR,8.8.8.0/24))",
                "((UNKNOWN,fixture),(IP-CIDR,10.0.0.0/8))",
                "((OR,((DOMAIN,fixture.invalid),(IP-CIDR,10.0.0.0/8))))",
                "((NOT,(IP-CIDR,10.0.0.0/8)))",
            ):
                with self.subTest(expression=expression):
                    item = replace(safe, rule=expression)
                    self.assertFalse(audit.is_local_composite(item))
                    _, _, incomplete, _ = audit.audit_artifact_contents([item], root)
                    self.assertTrue(incomplete)

    def test_requested_content_validation_cannot_return_zero_for_missing_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repo = root / "repo"
            repo.mkdir()
            RulePolicyAuditTests().make_repo(repo)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(audit.main([str(repo), "--artifact-root", str(root / "absent"), "--json"]), 2)

    def test_malformed_active_entries_are_retained_and_make_content_incomplete(self) -> None:
        cases = (
            ("Egern", "Egern/AutoEgern.yaml", "rules:\n  - unknown_type: { match: fixture.invalid }\n"),
            ("Egern", "Egern/AutoEgern.yaml", "rules:\n  - domain:\n      policy: DIRECT\n"),
            ("Mihomo", "Mihomo/AutoMihomo.Mobile.yaml", "rules:\n  - UNKNOWN\n"),
        )
        for client, file, text in cases:
            with self.subTest(client=client, text=text), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                repo = self.order_repo(root, file)
                path = repo / file
                path.write_text(text, encoding="utf-8")
                (root / "manifest.json").write_text('{"schema":2,"sets":{}}', encoding="utf-8")
                refs = audit.extract_egern_rules(repo, path) if client == "Egern" else audit.extract_mihomo_rules(repo, client, path)
                self.assertEqual(len(refs), 1)
                _, _, incomplete, _ = audit.audit_artifact_contents(refs, root)
                self.assertTrue(incomplete)

    def test_disabled_egern_entry_with_comment_remains_inactive(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repo = self.order_repo(root)
            path = repo / "Egern/AutoEgern.yaml"
            path.write_text("""rules:
  - unknown_type:
      match: inactive.invalid
      disabled: true # historical entry
  - domain:
      match: active.invalid
      policy: DIRECT
      disabled: false # current entry
""", encoding="utf-8")
            refs = audit.extract_egern_rules(repo, path)
            self.assertEqual([item.rule for item in refs], ["active.invalid"])

    def test_final_catch_all_must_be_last_and_target_final(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = self.order_repo(Path(temporary))
            final = audit.RuleRef("Egern", "Egern/AutoEgern.yaml", 1, "Final", "*", "DEFAULT", "fixture")
            domain = audit.RuleRef("Egern", "Egern/AutoEgern.yaml", 2, "DIRECT", "unlisted.invalid", "DOMAIN", "fixture")
            self.assertTrue(audit.audit_canonical_order(repo, [final, domain]))
            self.assertTrue(audit.audit_provider_types([], [replace(final, policy="Proxy")]))
            self.assertTrue(audit.audit_final_catchalls(repo, [domain]))
            self.assertTrue(audit.audit_final_catchalls(repo, [final, final]))
            self.assertEqual(audit.audit_final_catchalls(repo, [domain, final]), [])


if __name__ == "__main__":
    unittest.main()
