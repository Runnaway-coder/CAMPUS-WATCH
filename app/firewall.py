from __future__ import annotations

import ipaddress
import platform
import re
import shutil
import subprocess
from dataclasses import dataclass

from .config import Settings


@dataclass(frozen=True)
class ActionResult:
    state: str  # DISABLED, PLANNED, APPLIED, FAILED, UNSUPPORTED
    action: str
    command: str = ""

    @property
    def ok(self) -> bool:
        return self.state in {"PLANNED", "APPLIED"}


class FirewallAdapter:
    """Actual enforcement is intentionally narrow; vendor gateways need explicit adapters."""
    TABLE = "campuswatch"

    def __init__(self, settings: Settings):
        self.settings = settings

    def validate_address(self, value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
        ip = ipaddress.ip_address(value.strip())
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
            raise ValueError(f"Refusing to change firewall state for protected address {ip}")
        if any(ip in network for network in self.settings.response_allowlist):
            raise ValueError(f"Refusing to change firewall state for allowlisted address {ip}")
        return ip

    @staticmethod
    def _run(args: list[str], *, input_text: str | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(args, check=True, timeout=10, capture_output=True, text=True, input=input_text)

    def initialize(self) -> ActionResult:
        if not self.settings.firewall_enabled:
            return ActionResult("DISABLED", "Firewall integration is disabled")
        if self.settings.firewall_dry_run:
            return ActionResult("PLANNED", "Firewall integration is in dry-run mode")
        if platform.system() != "Linux":
            return ActionResult("UNSUPPORTED", "Live enforcement requires the Linux nftables adapter; use a vendor gateway adapter for this platform")
        nft = shutil.which("nft")
        if not nft:
            return ActionResult("FAILED", "nft executable is unavailable")
        try:
            exists = subprocess.run([nft, "list", "table", "inet", self.TABLE], timeout=5,
                                    capture_output=True, text=True)
            if exists.returncode != 0:
                script = f"""add table inet {self.TABLE}
add set inet {self.TABLE} blocked4 {{ type ipv4_addr; flags timeout; }}
add set inet {self.TABLE} blocked6 {{ type ipv6_addr; flags timeout; }}
add chain inet {self.TABLE} input {{ type filter hook input priority -5; policy accept; }}
add chain inet {self.TABLE} forward {{ type filter hook forward priority -5; policy accept; }}
add rule inet {self.TABLE} input ip saddr @blocked4 drop
add rule inet {self.TABLE} input ip6 saddr @blocked6 drop
add rule inet {self.TABLE} forward ip saddr @blocked4 drop
add rule inet {self.TABLE} forward ip6 saddr @blocked6 drop
"""
                self._run([nft, "-f", "-"], input_text=script)
            else:
                self._ensure_existing_table(nft)
            return ActionResult("APPLIED", "nftables table and temporary-block sets are present")
        except (OSError, subprocess.SubprocessError) as exc:
            return ActionResult("FAILED", f"nftables initialization failed: {type(exc).__name__}")

    def _ensure_existing_table(self, nft: str) -> None:
        """Fail safely on a partially configured table instead of silently claiming readiness."""
        result = subprocess.run([nft, "list", "table", "inet", self.TABLE], timeout=5,
                                capture_output=True, text=True)
        if result.returncode:
            raise RuntimeError("Existing nftables table could not be inspected; reconcile it manually")
        ruleset = result.stdout.lower()

        requirements = {
            "set blocked4": (r"\btype ipv4_addr\b", r"\bflags[^;]*\btimeout\b"),
            "set blocked6": (r"\btype ipv6_addr\b", r"\bflags[^;]*\btimeout\b"),
            "chain input": (r"\btype filter\b", r"\bhook input\b", r"\bpolicy accept\b", r"\bip saddr @blocked4 drop\b", r"\bip6 saddr @blocked6 drop\b"),
            "chain forward": (r"\btype filter\b", r"\bhook forward\b", r"\bpolicy accept\b", r"\bip saddr @blocked4 drop\b", r"\bip6 saddr @blocked6 drop\b"),
        }
        for name, patterns in requirements.items():
            kind, object_name = name.split(" ", 1)
            content = self._block_content(ruleset, kind, object_name)
            if content is None or not all(re.search(pattern, content) for pattern in patterns):
                raise RuntimeError(f"Existing nftables {name} does not match the required CampusWatch ruleset")

    @staticmethod
    def _block_content(ruleset: str, kind: str, name: str) -> str | None:
        """Extract an nft object body while respecting nested element braces."""
        match = re.search(rf"\b{re.escape(kind)}\s+{re.escape(name)}\s*\{{", ruleset)
        if match is None:
            return None
        depth = 1
        for index in range(match.end(), len(ruleset)):
            if ruleset[index] == "{":
                depth += 1
            elif ruleset[index] == "}":
                depth -= 1
                if depth == 0:
                    return re.sub(r"\s+", " ", ruleset[match.end():index])
        return None

    def _has_element(self, nft: str, family_set: str, address: ipaddress._BaseAddress) -> bool:
        result = subprocess.run([nft, "list", "set", "inet", self.TABLE, family_set], timeout=5,
                                capture_output=True, text=True)
        if result.returncode:
            raise RuntimeError("nftables block set could not be inspected; refusing an unverified retry")
        body = self._block_content(result.stdout.lower(), "set", family_set)
        if body is None:
            raise RuntimeError("nftables block set output was not understood; refusing an unverified retry")
        address_text = re.escape(str(address).lower())
        return re.search(rf"(?<![0-9a-f:.]){address_text}(?![0-9a-f:.])", body) is not None

    def _change(self, operation: str, address: str, timeout_seconds: int | None = None) -> ActionResult:
        ip = self.validate_address(address)
        if not self.settings.firewall_enabled:
            return ActionResult("DISABLED", "Firewall integration is disabled")
        duration_seconds = max(1, min(timeout_seconds if timeout_seconds is not None
                                      else self.settings.block_minutes * 60, 86400))
        family_set = "blocked4" if ip.version == 4 else "blocked6"
        if operation == "block":
            command = f"nft add element inet {self.TABLE} {family_set} {{ {ip} timeout {duration_seconds}s }}"
            message = f"Block {ip} for {duration_seconds} seconds"
            script = f"add element inet {self.TABLE} {family_set} {{ {ip} timeout {duration_seconds}s }}\n"
            refresh_script = (f"delete element inet {self.TABLE} {family_set} {{ {ip} }}\n"
                              f"add element inet {self.TABLE} {family_set} {{ {ip} timeout {duration_seconds}s }}\n")
        else:
            command = f"nft delete element inet {self.TABLE} {family_set} {{ {ip} }}"
            message = f"Remove block for {ip}"
            script = f"delete element inet {self.TABLE} {family_set} {{ {ip} }}\n"
        if self.settings.firewall_dry_run:
            return ActionResult("PLANNED", f"DRY-RUN: {message}; no firewall state changed", command)
        if not ip.is_global:
            raise ValueError(f"Refusing live firewall change for non-global address {ip}; use an approved internal-control adapter")
        if platform.system() != "Linux":
            return ActionResult("UNSUPPORTED", "Live firewall change is unsupported on this host; configure a vendor-specific gateway adapter")
        nft = shutil.which("nft")
        if not nft:
            return ActionResult("FAILED", "nft executable is unavailable")
        try:
            present = self._has_element(nft, family_set, ip)
            if operation == "unblock" and not present:
                return ActionResult("APPLIED", f"APPLIED: {ip} is already absent from the temporary block set", command)
            if operation == "block" and present:
                try:
                    # A single nft -f transaction replaces the element without a packet-visible gap.
                    self._run([nft, "-f", "-"], input_text=refresh_script)
                except subprocess.CalledProcessError:
                    # It may have expired between inspection and replacement; ensure the block instead.
                    if self._has_element(nft, family_set, ip):
                        raise
                    self._run([nft, "-f", "-"], input_text=script)
                return ActionResult("APPLIED", f"APPLIED: {ip} was already present; temporary timeout refreshed atomically", command)
            self._run([nft, "-f", "-"], input_text=script)
            return ActionResult("APPLIED", f"APPLIED: {message}", command)
        except RuntimeError as exc:
            return ActionResult("FAILED", f"FAILED: {exc}", command)
        except subprocess.CalledProcessError as exc:
            detail = (exc.stderr or "nftables rejected the change").strip()[:250]
            return ActionResult("FAILED", f"FAILED: {detail}", command)
        except (OSError, subprocess.SubprocessError) as exc:
            return ActionResult("FAILED", f"FAILED: nftables command error ({type(exc).__name__})", command)

    def block(self, address: str, timeout_seconds: int | None = None) -> ActionResult:
        return self._change("block", address, timeout_seconds)

    def unblock(self, address: str) -> ActionResult:
        return self._change("unblock", address)

    def rate_limit(self, address: str) -> ActionResult:
        self.validate_address(address)
        return ActionResult("UNSUPPORTED", "Rate limiting is not advertised until a tested, expiring gateway adapter is configured")
