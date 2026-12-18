#!/usr/bin/env python3
"""Replace real identifiers in recorded events before they go into Git.

Account IDs, access key IDs, public IPs, instance/ENI IDs and session tokens
become documentation values (RFC 5737 IPs, AWS's example account). Internal
10.20.x.x addresses are kept: they are lab-only and needed by the rules.
Usage: sanitize.py <in.json> <out.json> --account 123... [--ip a.b.c.d ...]
"""
import argparse, re

ap = argparse.ArgumentParser()
ap.add_argument("src"); ap.add_argument("dst")
ap.add_argument("--account", required=True)
args = ap.parse_args()
s = open(args.src).read()

s = s.replace(args.account, "123456789012")
s = re.sub(r"\b(AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16}\b", lambda m: "EXAMPLE" + m.group(1) + "KEYID00000", s)
s = re.sub(r"\bi-[0-9a-f]{17}\b", "i-0123456789abcdef0", s)
s = re.sub(r"\beni-[0-9a-f]{17}\b", "eni-0123456789abcdef0", s)
s = re.sub(r"\bfl-[0-9a-f]{17}\b", "fl-0123456789abcdef0", s)
s = re.sub(r"(?i)(sessionToken|x-amz-security-token)(\\?\"?\s*:\s*\\?\")[^\"\\]+", r"\1\2REDACTED", s)
# Any public IPv4 (not 10.x, not 169.254.x, not 127.x, not 172.17.x docker) -> 203.0.113.x
def ip(m):
    a = m.group(0); o = list(map(int, a.split(".")))
    if o[0] in (10, 127) or (o[0] == 169 and o[1] == 254) or (o[0] == 172 and 16 <= o[1] <= 31) or a.startswith("203.0.113."):
        return a
    return f"203.0.113.{o[3] % 250 + 1}"
s = re.sub(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", ip, s)
open(args.dst, "w").write(s)
