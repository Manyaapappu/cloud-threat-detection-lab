"""Normalize raw Wazuh events (archives.json / alerts.json lines) into ``Event``.

One function per log source. Each one picks the event's own timestamp, the
host, who did it, from/to where, what was done and to what, plus a ``key``:
a fingerprint of the behaviour with the variable parts (PIDs, ports, literal
values) removed, used to ask "how often did this happen in the baseline?".
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

from chainhunt.inventory import Inventory, clean_ip
from chainhunt.model import Event

Raw = dict[str, Any]
UTC = timezone.utc

# ---------------------------------------------------------------- timestamps


def parse_wazuh_ts(s: str) -> datetime:
    """'2026-12-17T05:18:12.364+0000'"""
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f%z").astimezone(UTC)


def parse_iso(s: str) -> datetime:
    """'2026-12-17T05:12:07Z' or with fractional seconds / offset."""
    return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(UTC)


def from_epoch(s: str | float) -> datetime:
    return datetime.fromtimestamp(float(s), UTC)


_SYSLOG_TS = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})")
_AUDIT_TS = re.compile(r"msg=audit\((\d+\.\d+):")
_PG_LINE = re.compile(
    r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?) UTC \[\d+\] (\S+)@(\S+) (\S+) (\w+):\s+(.*)$", re.S
)
_WEB_TS = re.compile(r"\[(\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\]")


def syslog_time(full_log: str, seen: datetime) -> datetime | None:
    """Syslog has no year; borrow it from when Wazuh saw the line."""
    m = _SYSLOG_TS.match(full_log)
    if not m:
        return None
    t = datetime.strptime(f"{seen.year} {m.group(1)}", "%Y %b %d %H:%M:%S").replace(tzinfo=UTC)
    if t - seen > timedelta(days=1):  # line from December, seen in January
        t = t.replace(year=seen.year - 1)
    return t


# ---------------------------------------------------------------- helpers

_NUM = re.compile(r"\b\d+\b")
_QUOTED = re.compile(r"'(?:[^']|'')*'")
_WS = re.compile(r"\s+")
SQLI_CHARS = re.compile(r"('|%27|--|%2d%2d|union|select|\bor\b\s*1=1)", re.I)


def shape(text: str, limit: int = 80) -> str:
    """Remove the parts of a message that change every time (numbers, quoted values)."""
    t = _QUOTED.sub("?", text)
    t = _NUM.sub("#", t)
    return _WS.sub(" ", t).strip().lower()[:limit]


def base(path: str | None) -> str:
    return os.path.basename(path or "") or "?"


def first(*vals: Any) -> Any:
    return next((v for v in vals if v not in (None, "", "-")), None)


def location(raw: Raw) -> str:
    loc = raw.get("location", "")
    return re.sub(r"access\.log\.\S+$", "access.log", loc)


# ---------------------------------------------------------------- source detection


def source_of(raw: Raw) -> str:
    loc = raw.get("location", "")
    dec = (raw.get("decoder") or {}).get("name", "")
    data = raw.get("data") or {}
    aws = data.get("aws") or {}
    if loc == "Wazuh-AWS" or aws:
        if aws.get("source") == "cloudtrail":
            return "cloudtrail"
        if aws.get("source") == "vpc":
            return "vpcflow"
        if data.get("detail-type") == "GuardDuty Finding" or '"GuardDuty Finding"' in raw.get("full_log", ""):
            return "guardduty"
        return "aws_other"
    if "/zeek/" in loc:
        return "zeek_" + base(loc).removesuffix(".log")
    if "postgresql" in loc:
        return "postgres"
    if loc.endswith("audit.log") or dec == "auditd":
        return "auditd"
    if "juice-shop/access" in loc or dec == "web-accesslog":
        return "web"
    if "docker/containers" in loc:
        return "app_log"
    if "osquery" in loc:
        return "osquery"
    if dec in ("sshd", "pam", "sudo", "su", "useradd", "usermod", "groupadd", "userdel", "passwd"):
        return "auth"
    return "other"


# ---------------------------------------------------------------- per-source parsers

Fields = dict[str, Any]


def p_cloudtrail(raw: Raw, inv: Inventory, seen: datetime) -> Fields | None:
    a = raw["data"]["aws"]
    if a.get("eventName") in (None, "eventName"):
        return None
    ui = a.get("userIdentity") or {}
    arn = ui.get("arn") or ""
    principal, host = "aws:" + (ui.get("type") or "unknown"), "aws"
    role_kind = principal
    m = re.search(r":assumed-role/([^/]+)/(.+)$", arn)
    if m:
        role, session = m.groups()
        if role.startswith("AWSReservedSSO_"):
            principal = role_kind = f"sso:{session}"
        else:
            principal = f"role:{role}"
            role_kind = "role:" + re.sub(r"-[0-9a-z]{6,}(-role)?$", "-*", role)  # stratus-red-team-ec2-get-pwd-ab12cd -> -*
            if session in inv.instance_to_host:
                host = inv.instance_to_host[session]
    elif ":user/" in arn:
        principal = role_kind = "iam:" + arn.rsplit("/", 1)[1]
    elif ui.get("type") == "Root":
        principal = role_kind = "aws:root"
    params = a.get("requestParameters") or {}
    obj = ""
    if isinstance(params, dict):
        for k in ("userName", "roleName", "policyArn", "bucketName", "name", "trailName", "instanceId", "detectorId"):
            if params.get(k):
                obj += f"{k}={params[k]} "
    err = a.get("errorCode")
    svc = (a.get("eventSource") or "").split(".")[0]
    src_ip = clean_ip(a.get("sourceIPAddress"))
    # For server roles the usual caller IP is our NAT; a new one is worth noticing.
    ip_part = f"|src={src_ip}" if principal.startswith("role:lab-") else ""
    return {
        "ts": parse_iso(a["eventTime"]) if a.get("eventTime") else seen,
        "host": host,
        "principal": principal,
        "src_ip": src_ip,
        "dst_ip": None,
        "action": f"aws:{a['eventName']}" + (f" ({err})" if err else ""),
        "obj": (obj.strip() or svc)[:200],
        "key": f"ct|{svc}|{a['eventName']}|{role_kind}|{'err' if err else 'ok'}{ip_part}",
    }


def _zone(ip: str | None, inv: Inventory) -> str:
    h = inv.host_of_ip(ip)
    return h or "internet"


def p_vpcflow(raw: Raw, inv: Inventory, seen: datetime) -> Fields | None:
    a = raw["data"]["aws"]
    if a.get("srcaddr") in (None, "srcaddr", "-"):
        return None  # header row
    src, dst = a["srcaddr"], a["dstaddr"]
    sport, dport = int(a.get("srcport") or 0), int(a.get("dstport") or 0)
    svc_port = dport if dport and dport < 32768 else (sport if sport and sport < 32768 else "eph")
    sz, dz = _zone(src, inv), _zone(dst, inv)
    # Internet -> us is mostly scanners on random ports: one key, port ignored.
    port_part = "*" if sz == "internet" else str(svc_port)
    return {
        "ts": parse_iso(a["start"]) if a.get("start", "").endswith("Z") else seen,
        "host": inv.host_of_ip(dst) if inv.is_internal(dst) else (inv.host_of_ip(src) or "aws"),
        "principal": None,
        "src_ip": src,
        "dst_ip": dst,
        "action": f"flow:{a.get('action', '?')}",
        "obj": f"{dst}:{dport}/{a.get('protocol', '?')} ({a.get('bytes', '?')} bytes)",
        "key": f"flow|{a.get('action')}|{sz}|{dz}|{port_part}",
    }


def p_guardduty(raw: Raw, inv: Inventory, seen: datetime) -> Fields | None:
    d = (raw.get("data") or {}).get("detail") or {}
    res = d.get("resource") or {}
    ak = res.get("accessKeyDetails") or {}
    inst = (res.get("instanceDetails") or {}).get("instanceId")
    session = (ak.get("principalId") or ":").split(":", 1)[1]
    user = ak.get("userName") or ""
    principal = f"sso:{session}" if user.startswith("AWSReservedSSO_") else (f"role:{user}" if user else None)
    host = inv.instance_to_host.get(inst or "") or inv.instance_to_host.get(session) or "aws"
    act = (d.get("service") or {}).get("action") or {}
    ip = None
    for k in ("awsApiCallAction", "networkConnectionAction", "portProbeAction"):
        rip = (act.get(k) or {}).get("remoteIpDetails") or {}
        ip = ip or rip.get("ipAddressV4")
    ts = first(d.get("updatedAt"), (raw.get("data") or {}).get("time"))
    return {
        "ts": parse_iso(ts) if ts else seen,
        "host": host,
        "principal": principal,
        "src_ip": clean_ip(ip),
        "dst_ip": None,
        "action": f"guardduty:{d.get('type', '?')}",
        "obj": f"severity {d.get('severity', '?')}",
        "key": f"gd|{d.get('type')}",
    }


# The monitoring stack and the cloud agent run commands all day. Their timing
# (agent restarts, Zeek crash handling, package updates) differs between runs, so
# their rarity is noise. They still count if a Wazuh rule fires on them.
TOOLING_EXES = re.compile(r"^(wazuh-|osquery|zeek|zeekctl|amazon-ssm-agent|ssm-|snap|apt|dpkg|unattended-upgr)")
AUTOMATION_CWD = ("/var/snap/amazon-ssm-agent/", "/var/lib/amazon/ssm/", "/opt/zeek", "/var/ossec")


def p_auditd(raw: Raw, inv: Inventory, seen: datetime) -> Fields | None:
    au = (raw.get("data") or {}).get("audit") or {}
    host = inv.canon_host((raw.get("agent") or {}).get("name"))
    m = _AUDIT_TS.search(raw.get("full_log", ""))
    user = inv.user_name(host, au.get("auid"))
    ex = au.get("execve") or {}
    argv = [ex[f"a{i}"] for i in range(int(ex.get("argc") or 0)) if f"a{i}" in ex]
    exe = base(au.get("exe")) if au.get("exe") else (argv[0] if argv else au.get("command") or "?")
    cmd = " ".join(argv) or au.get("command") or ""
    kind = "exec" if au.get("syscall") == "59" or argv else f"audit_{au.get('type', '?').lower()}"
    # A named person's session (deploy, alice) vs the system (services, cron, root).
    session = "user" if user and user != "root" else "sys"
    cwd = au.get("cwd") or ""
    automated = session == "sys" and (bool(TOOLING_EXES.match(exe)) or cwd.startswith(AUTOMATION_CWD))
    return {
        "ts": from_epoch(m.group(1)) if m else seen,
        "host": host,
        # euid 0 under a login session is still that person: auid follows them through sudo.
        "principal": f"{host}/{user}" if user else (f"{host}/root" if au.get("euid") == "0" else None),
        "src_ip": None,
        "dst_ip": None,
        "action": f"{kind}:{exe}",
        "obj": cmd[:300],
        "key": f"audit|{host}|{kind}|{exe}|{session}",
        "tags": ("automation",) if automated else (),
    }


def p_auth(raw: Raw, inv: Inventory, seen: datetime) -> Fields | None:
    full = raw.get("full_log", "")
    data = raw.get("data") or {}
    dec = (raw.get("decoder") or {}).get("name", "")
    host = inv.canon_host((raw.get("agent") or {}).get("name"))
    user = first(data.get("dstuser"), data.get("srcuser"))
    obj = ""
    if dec == "sshd":
        m = re.search(r"sshd\[\d+\]: (.*)", full)
        msg = m.group(1) if m else full
        if "Failed password" in msg or "authentication failure" in msg:
            act = "ssh:failed"
        elif msg.startswith("Accepted"):
            act = "ssh:accepted"
        elif "Invalid user" in msg:
            act = "ssh:invalid_user"
        else:
            act = "ssh:" + shape(re.sub(r"\d+\.\d+\.\d+\.\d+", "IP", msg), 30).replace(" ", "_")
        obj = msg[:200]
    elif dec == "sudo":
        act, obj = "sudo", data.get("command", "")[:300]
        user = data.get("srcuser") or user
    elif dec == "pam":
        m = re.search(r"pam_unix\(([^:]+):(\w+)\): (session \w+|authentication failure)", full)
        act = "pam:" + (f"{m.group(1)}:{m.group(3).replace(' ', '_')}" if m else "other")
        obj = full[:200]
    else:
        act = dec
        obj = " ".join(f"{k}={v}" for k, v in data.items() if v)[:200] or full[:200]
    src = clean_ip(data.get("srcip"))
    sudo_bin = base(obj.split()[0]) if dec == "sudo" and obj else ""
    return {
        "ts": syslog_time(full, seen) or seen,
        "host": host,
        "principal": f"{host}/{user}" if user else None,
        "src_ip": src,
        "dst_ip": None,
        "action": act,
        "obj": obj,
        # who is on the far end matters more than the exact IP: our host, or the internet
        "key": f"auth|{host}|{act}|{user if dec in ('sudo', 'pam') else ''}|{sudo_bin}|{_zone(src, inv) if src else ''}",
    }


def p_zeek(raw: Raw, inv: Inventory, seen: datetime) -> Fields | None:
    d = raw.get("data") or {}
    kind = source_of(raw).removeprefix("zeek_")
    idd = d.get("id") or {}
    orig = clean_ip(idd.get("orig_h") or d.get("id.orig_h"))
    resp = clean_ip(idd.get("resp_h") or d.get("id.resp_h"))
    port = str(idd.get("resp_p") or d.get("id.resp_p") or "")
    host = inv.canon_host((raw.get("agent") or {}).get("name"))
    oz, rz = _zone(orig, inv), _zone(resp, inv)
    if kind == "conn":
        act, obj = f"conn:{d.get('service') or d.get('proto') or '?'}", f"{resp}:{port} sent={d.get('orig_bytes', '?')}B"
        key = f"zeek|conn|{oz}|{rz}|{port if rz != 'internet' or int(port or 0) < 1024 else 'hi'}"
    elif kind == "http":
        path = (d.get("uri") or "").split("?", 1)[0]
        act, obj = f"http:{d.get('method') or '?'}", f"{d.get('host') or resp}{d.get('uri') or ''}"[:300]
        key = f"zeek|http|{oz}|{rz}|{d.get('method')}|{shape(path, 60)}|{'sqli' if SQLI_CHARS.search(d.get('uri') or '') else ''}"
    elif kind == "dns":
        act, obj = "dns:query", d.get("query") or ""
        key = f"zeek|dns|{oz}|{'.'.join((d.get('query') or '').split('.')[-3:])}"
    else:
        act, obj = f"{kind}", d.get("server_name") or f"{resp}:{port}"
        key = f"zeek|{kind}|{oz}|{rz}|{d.get('server_name') or port}"
    return {
        "ts": from_epoch(d["ts"]) if d.get("ts") else seen,
        "host": host,
        "principal": None,
        "src_ip": orig,
        "dst_ip": resp,
        "action": act,
        "obj": obj,
        "key": key,
    }


def p_postgres(raw: Raw, inv: Inventory, seen: datetime) -> Fields | None:
    full = raw.get("full_log", "")
    host = inv.canon_host((raw.get("agent") or {}).get("name"))
    m = _PG_LINE.match(full)
    if not m:
        return {"ts": seen, "host": host, "principal": None, "src_ip": None, "dst_ip": None,
                "action": "db:other", "obj": full[:200], "key": f"pg|other|{shape(full, 40)}"}
    ts, user, db, client, _level, msg = m.groups()
    if msg.startswith("statement:"):
        act, obj = "db:statement", msg.removeprefix("statement:").strip()
    else:
        act, obj = "db:" + shape(msg, 30).split(":")[0].replace(" ", "_"), msg
    user = None if user == "[unknown]" else user
    return {
        "ts": datetime.strptime(ts.split(".")[0], "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC),
        "host": host,
        "principal": f"{host}/db:{user}" if user else None,
        "src_ip": clean_ip(client),
        "dst_ip": None,
        "action": act,
        "obj": obj[:300],
        "key": f"pg|{user}|{act}|{shape(obj, 60)}",
    }


def p_web(raw: Raw, inv: Inventory, seen: datetime) -> Fields | None:
    d = raw.get("data") or {}
    full = raw.get("full_log", "")
    host = inv.canon_host((raw.get("agent") or {}).get("name"))
    m = _WEB_TS.search(full)
    url = d.get("url") or ""
    status = str(d.get("id") or "?")
    method = d.get("protocol") or "?"  # Wazuh's web-accesslog decoder puts the method in "protocol"
    src = clean_ip(d.get("srcip"))
    return {
        "ts": datetime.strptime(m.group(1), "%d/%b/%Y:%H:%M:%S %z").astimezone(UTC) if m else seen,
        "host": host,
        "principal": None,
        "src_ip": src,
        "dst_ip": None,
        "action": f"http:{method}",
        "obj": f"{url} -> {status}"[:300],
        "key": f"web|{method}|{shape(url.split('?', 1)[0], 60)}|{status[:1]}xx|{'sqli' if SQLI_CHARS.search(url) else ''}",
    }


def p_app_log(raw: Raw, inv: Inventory, seen: datetime) -> Fields | None:
    d = raw.get("data") or {}
    msg = (d.get("log") or raw.get("full_log", "")).strip()
    return {
        "ts": parse_iso(d["time"][:26] + "Z") if d.get("time") else seen,
        "host": inv.canon_host((raw.get("agent") or {}).get("name")),
        "principal": None,
        "src_ip": None,
        "dst_ip": None,
        "action": f"app:{d.get('stream', 'log')}",
        "obj": msg[:300],
        "key": f"app|{d.get('@source', '')}|{shape(msg, 50)}",
    }


def p_generic(raw: Raw, inv: Inventory, seen: datetime) -> Fields | None:
    data = raw.get("data") or {}
    full = raw.get("full_log", "")
    dec = (raw.get("decoder") or {}).get("name", "") or "none"
    src = source_of(raw)
    if src == "osquery":
        act, obj = f"osquery:{data.get('name')}:{data.get('action')}", str(data.get("columns", ""))[:300]
    else:
        act, obj = dec, full[:300]
    return {
        "ts": syslog_time(full, seen) or seen,
        "host": inv.canon_host((raw.get("agent") or {}).get("name")),
        "principal": None,
        "src_ip": clean_ip(data.get("srcip")),
        "dst_ip": None,
        "action": act,
        "obj": obj,
        "key": f"{src}|{dec}|{shape(act + ' ' + obj, 50)}",
    }


PARSERS: dict[str, Callable[[Raw, Inventory, datetime], Fields | None]] = {
    "cloudtrail": p_cloudtrail,
    "vpcflow": p_vpcflow,
    "guardduty": p_guardduty,
    "auditd": p_auditd,
    "auth": p_auth,
    "zeek_conn": p_zeek,
    "zeek_http": p_zeek,
    "zeek_dns": p_zeek,
    "zeek_ssl": p_zeek,
    "postgres": p_postgres,
    "web": p_web,
    "app_log": p_app_log,
}


# Replays a rule change on data recorded before it (docs/debug-log.md, Phase 4):
# the first version of 100152 also fired on blocked internet NTP; it now only fires
# for internal destinations and the rest is 100153 (level 3).
def _rule_fixup(rule: dict[str, Any], raw: Raw) -> dict[str, Any]:
    if rule.get("id") == "100152":
        dst = ((raw.get("data") or {}).get("aws") or {}).get("dstaddr", "")
        if not dst.startswith("10."):
            return {"id": "100153", "level": 3, "description": "Outbound traffic blocked by security group"}
    return rule


def normalize(raw: Raw, inv: Inventory) -> Event | None:
    """Raw Wazuh event -> Event, or None for lines that aren't events (headers)."""
    seen = parse_wazuh_ts(raw["timestamp"])
    src = source_of(raw)
    try:
        f = PARSERS.get(src, p_generic)(raw, inv, seen)
    except (KeyError, ValueError, TypeError, AttributeError):
        f = p_generic(raw, inv, seen)  # never drop an event because one field was odd
        src = "other"
    if f is None:
        return None
    rule = _rule_fixup(raw.get("rule") or {}, raw)
    mitre = rule.get("mitre") or {}
    dec = (raw.get("decoder") or {}).get("name")
    return Event(
        event_id=str(raw.get("id", "")),
        seen=seen,
        source=src,
        raw_source=location(raw) + (f" ({dec})" if dec else ""),
        rule_id=rule.get("id"),
        rule_level=int(rule.get("level") or 0),
        rule_desc=rule.get("description"),
        mitre=tuple(mitre.get("id") or ()),
        tactics=tuple(t.lower().replace(" ", "-") for t in mitre.get("tactic") or ()),
        **f,
    )
