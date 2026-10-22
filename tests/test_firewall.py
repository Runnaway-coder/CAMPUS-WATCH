from __future__ import annotations

import ipaddress
from subprocess import CompletedProcess

import pytest

from app.config import Settings
from app.firewall import FirewallAdapter


def test_dry_run_plans_without_running_nft(monkeypatch):
    firewall = FirewallAdapter(Settings(firewall_enabled=True, firewall_dry_run=True))
    monkeypatch.setattr(firewall, "_run", lambda *args, **kwargs: pytest.fail("dry run invoked a command"))
    result = firewall.block("203.0.113.8")
    assert result.state == "PLANNED"
    assert "no firewall state changed" in result.action


def test_firewall_refuses_protected_networks():
    firewall = FirewallAdapter(Settings(firewall_enabled=True, firewall_dry_run=True,
                                       allowlist_cidrs=("10.0.0.0/8",)))
    with pytest.raises(ValueError, match="allowlisted"):
        firewall.block("10.10.0.9")
    with pytest.raises(ValueError, match="protected"):
        firewall.block("127.0.0.1")


def test_firewall_live_action_never_claims_unsupported_platform_applied(monkeypatch):
    import app.firewall as module
    firewall = FirewallAdapter(Settings(firewall_enabled=True, firewall_dry_run=False))
    monkeypatch.setattr(module.platform, "system", lambda: "Darwin")
    result = firewall.block("8.8.8.8")
    assert result.state == "UNSUPPORTED"
    assert "vendor-specific" in result.action


def test_firewall_ipv6_plan_uses_ipv6_set():
    firewall = FirewallAdapter(Settings(firewall_enabled=True, firewall_dry_run=True))
    result = firewall.block("2001:db8::12")
    assert result.state == "PLANNED"
    assert "blocked6" in result.command


def test_existing_nftables_table_must_contain_both_family_drop_chains(monkeypatch):
    firewall = FirewallAdapter(Settings(operator_token="x" * 32, firewall_enabled=True, firewall_dry_run=False,
                                        allowlist_cidrs=("10.0.0.0/8",)))
    good = """table inet campuswatch {
      set blocked4 { type ipv4_addr; flags timeout; elements = { 8.8.8.8 timeout 10m }; }
      set blocked6 { type ipv6_addr; flags timeout; elements = { 2001:4860:4860::8888 timeout 10m }; }
      chain input { type filter hook input priority -5; policy accept; ip saddr @blocked4 drop; ip6 saddr @blocked6 drop; }
      chain forward { type filter hook forward priority -5; policy accept; ip saddr @blocked4 drop; ip6 saddr @blocked6 drop; }
    }"""
    monkeypatch.setattr("app.firewall.subprocess.run", lambda *a, **k: CompletedProcess(a[0], 0, good, ""))
    firewall._ensure_existing_table("nft")
    bad = good.replace("ip6 saddr @blocked6 drop;", "")
    monkeypatch.setattr("app.firewall.subprocess.run", lambda *a, **k: CompletedProcess(a[0], 0, bad, ""))
    with pytest.raises(RuntimeError, match="required CampusWatch ruleset"):
        firewall._ensure_existing_table("nft")


def test_repeated_firewall_block_atomically_refreshes_element_timeout(monkeypatch):
    import app.firewall as module

    firewall = FirewallAdapter(Settings(firewall_enabled=True, firewall_dry_run=False))
    monkeypatch.setattr(module.platform, "system", lambda: "Linux")
    monkeypatch.setattr(module.shutil, "which", lambda _: "/usr/sbin/nft")
    monkeypatch.setattr(firewall, "_has_element", lambda *_: True)
    calls = []
    monkeypatch.setattr(firewall, "_run", lambda args, *, input_text=None: calls.append((args, input_text)))
    blocked = firewall.block("8.8.8.8")
    assert blocked.state == "APPLIED" and "timeout refreshed atomically" in blocked.action
    assert len(calls) == 1 and calls[0][0] == ["/usr/sbin/nft", "-f", "-"]
    assert "delete element inet campuswatch blocked4 { 8.8.8.8 }" in calls[0][1]
    assert "add element inet campuswatch blocked4 { 8.8.8.8 timeout 600s }" in calls[0][1]

    monkeypatch.setattr(firewall, "_has_element", lambda *_: False)
    unblocked = firewall.unblock("8.8.8.8")
    assert unblocked.state == "APPLIED" and "already absent" in unblocked.action
    assert len(calls) == 1


def test_firewall_set_parser_handles_nested_elements(monkeypatch):
    output = "set blocked6 { type ipv6_addr; flags timeout; elements = { 2001:4860:4860::8888 timeout 10m }; }"
    monkeypatch.setattr("app.firewall.subprocess.run", lambda *a, **k: CompletedProcess(a[0], 0, output, ""))
    firewall = FirewallAdapter(Settings())
    assert firewall._has_element("nft", "blocked6", ipaddress.ip_address("2001:4860:4860::8888"))


def test_webhook_redirects_are_rejected():
    from app.notifiers import _RejectRedirects

    assert _RejectRedirects().redirect_request(None, None, 307, "Temporary Redirect", {}, "http://internal/") is None
