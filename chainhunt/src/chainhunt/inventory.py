"""Which names, IPs, instance IDs and user IDs belong to which host.

Logs name the same machine many ways: the Wazuh agent name (lab-app), the
syslog hostname (ip-10-20-10-16), its private IP, and its EC2 instance ID in
CloudTrail role sessions. Correlation only works once they're all one name.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

_IP_HOSTNAME = re.compile(r"^ip-(\d+)-(\d+)-(\d+)-(\d+)$")


@dataclass
class Inventory:
    internal_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(
        default_factory=lambda: [ipaddress.ip_network("10.0.0.0/8")]
    )
    ip_to_host: dict[str, str] = field(default_factory=dict)
    instance_to_host: dict[str, str] = field(default_factory=dict)
    alias_to_host: dict[str, str] = field(default_factory=dict)
    uid_names: dict[tuple[str, str], str] = field(default_factory=dict)  # (host, uid) -> user name

    @classmethod
    def load(cls, path: Path | None) -> Inventory:
        """Read an inventory file. Format: see README (hosts with name, ips, instance_id)."""
        inv = cls()
        if path is None or not path.exists():
            return inv
        doc = json.loads(path.read_text())
        if doc.get("internal_cidrs"):
            inv.internal_cidrs = [ipaddress.ip_network(c) for c in doc["internal_cidrs"]]
        for h in doc.get("hosts", []):
            for ip in h.get("ips", []):
                inv.ip_to_host[ip] = h["name"]
            if h.get("instance_id"):
                inv.instance_to_host[h["instance_id"]] = h["name"]
            for a in h.get("aliases", []):
                inv.alias_to_host[a] = h["name"]
        return inv

    def learn_agent(self, name: str | None, ip: str | None) -> None:
        """Wazuh agents report their own name and IP."""
        if name and ip and ip not in ("any", "127.0.0.1"):
            self.ip_to_host.setdefault(ip, name)

    def learn_uid(self, host: str, uid: str, name: str) -> None:
        """useradd/passwd lines tell us which login a numeric auditd auid is."""
        self.uid_names[(host, uid)] = name

    def is_internal(self, ip: str | None) -> bool:
        if not ip:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.internal_cidrs)

    def host_of_ip(self, ip: str | None) -> str | None:
        if not ip:
            return None
        if ip in self.ip_to_host:
            return self.ip_to_host[ip]
        return f"internal:{ip}" if self.is_internal(ip) else None

    def canon_host(self, name: str | None) -> str:
        """Turn any agent or syslog host name into the inventory name."""
        if not name:
            return "unknown"
        if name in self.alias_to_host:
            return self.alias_to_host[name]
        m = _IP_HOSTNAME.match(name)
        if m:
            ip = ".".join(m.groups())
            return self.ip_to_host.get(ip, name)
        return name

    def user_name(self, host: str, uid: str | None) -> str | None:
        if uid is None or uid in ("4294967295", "-1", "unset"):
            return None
        if uid == "0":
            return "root"
        return self.uid_names.get((host, uid), f"uid{uid}")


def clean_ip(ip: str | None) -> str | None:
    """'::ffff:10.20.20.138' -> '10.20.20.138'; service names like 'ec2.amazonaws.com' -> None."""
    if not ip:
        return None
    ip = ip.strip()
    if ip.startswith("::ffff:"):
        ip = ip[7:]
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return None
    return ip
