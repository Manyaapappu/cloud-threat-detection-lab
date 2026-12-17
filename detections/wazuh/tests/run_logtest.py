#!/usr/bin/env python3
"""Replay recorded events through Wazuh's logtest socket and check which rule fires.
Runs ON lab-wazuh: python3 run_logtest.py cases.json
Each case: {name, event, log_format, location, expect: "ruleid|ruleid" or "none"}.
Cases sharing a session let frequency rules (e.g. 5 events in 2 minutes) build up."""
import json, socket, struct, sys

SOCK = "/var/ossec/queue/sockets/logtest"


def ask(payload):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(SOCK)
    data = json.dumps(payload).encode()
    s.sendall(struct.pack("<I", len(data)) + data)
    size = struct.unpack("<I", s.recv(4))[0]
    buf = b""
    while len(buf) < size:
        buf += s.recv(size - len(buf))
    s.close()
    return json.loads(buf)


cases = json.load(open(sys.argv[1]))
token, ok, last = None, 0, {}
for c in cases:
    params = {"event": c["event"], "log_format": c["log_format"], "location": c["location"]}
    if token:
        params["token"] = token
    r = ask({"version": 1, "command": "log_processing", "parameters": params})
    token = r.get("data", {}).get("token", token)
    rule = r.get("data", {}).get("output", {}).get("rule", {})
    last[c["name"]] = (rule.get("id", "none"), rule.get("level", 0), c["expect"])
for name, (rid, lvl, exp) in last.items():
    good = rid in exp.split("|")
    ok += good
    print(f"{'PASS' if good else 'FAIL'}  {name:32} rule {rid:>6} level {lvl:>2}  (expected {exp})")
print(f"{ok}/{len(last)} passed")
sys.exit(0 if ok == len(last) else 1)
