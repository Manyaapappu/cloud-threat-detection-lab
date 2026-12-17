"""MITRE ATT&CK mapping for events no Wazuh rule labelled, and kill-chain order.

IDs follow ATT&CK v20 (e.g. disabling cloud logs is T1685.002, Defense Impairment).
Wazuh 4.14's built-in rules still use v13-era names; both are accepted.
"""

from __future__ import annotations

import re

from chainhunt.model import Event

TACTIC_ORDER = [
    "reconnaissance", "resource-development", "initial-access", "execution", "persistence",
    "privilege-escalation", "defense-evasion", "defense-impairment", "stealth", "credential-access",
    "discovery", "lateral-movement", "collection", "command-and-control", "exfiltration", "impact",
]


def tactic_order(t: str) -> int:
    return TACTIC_ORDER.index(t) if t in TACTIC_ORDER else len(TACTIC_ORDER)


# (source regex, action regex, object regex, technique, tactic). First match wins.
RULES: list[tuple[str, str, str, str, str]] = [
    ("cloudtrail", r"aws:(StopLogging|DeleteTrail|UpdateTrail|PutEventSelectors|DeleteFlowLogs|DeleteDetector|UpdateDetector)\b", "", "T1685.002", "defense-impairment"),
    ("cloudtrail", r"aws:(CreateUser|CreateAccessKey|CreateLoginProfile)\b", "", "T1136.003", "persistence"),
    ("cloudtrail", r"aws:(AttachUserPolicy|AttachRolePolicy|PutUserPolicy)\b", "AdministratorAccess", "T1098.003", "privilege-escalation"),
    ("cloudtrail", r"aws:PutBucketPolicy\b", "", "T1537", "exfiltration"),
    ("cloudtrail", r"aws:GetPasswordData\b", "", "T1552", "credential-access"),
    ("cloudtrail", r"aws:(GetParameters?|GetSecretValue)\b", r"^(?!name=/aws/service/)", "T1555.006", "credential-access"),
    ("cloudtrail", r"aws:(Describe|List|Get)\w+ \((AccessDenied|Client\.UnauthorizedOperation|UnauthorizedOperation)\)", "", "T1580", "discovery"),
    ("guardduty", r"CredentialExfiltration", "", "T1552.005", "credential-access"),
    ("guardduty", r"Stealth:|CloudTrailLoggingDisabled", "", "T1685.002", "defense-impairment"),
    ("web|zeek_http", r"http:", r"('|%27|--|union|select)", "T1190", "initial-access"),
    ("app_log", r"app:", r"SQLITE_ERROR|SequelizeDatabaseError|syntax error", "T1190", "initial-access"),
    ("auth", r"ssh:(failed|invalid_user)", "", "T1110.001", "credential-access"),
    ("auth", r"ssh:accepted", "", "T1078", "initial-access"),
    ("auth|auditd", r"sudo|exec:find", r"-exec\s+/(usr/)?bin/(ba|da|z)?sh", "T1548.003", "privilege-escalation"),
    ("auth|auditd", r"useradd|usermod|exec:useradd|exec:usermod", "", "T1136.001", "persistence"),
    ("auditd|auth", r"", r"(>>?|tee)\s*\S*/etc/cron|crontab\s+\S", "T1053.003", "persistence"),
    ("auditd", r"exec:aws", r"(ssm|secretsmanager) get-(parameter|secret)", "T1555.006", "credential-access"),
    ("auditd", r"exec:(curl|wget)", r"--data-binary|--upload-file| -T | -F |--post-file", "T1041", "exfiltration"),
    ("auditd", r"exec:(hydra|medusa|ncrack)", "", "T1110.001", "credential-access"),
    ("auditd", r"exec:(id|whoami|uname|hostname|ip|ifconfig|ps|ss|netstat)$", "", "T1082", "discovery"),
    ("auditd", r"exec:psql", r"(?i)select \* from|copy", "T1213", "collection"),
    ("postgres", r"db:statement", r"(?i)^\s*(copy\b|select \* from \w+\s*;?\s*$)", "T1213", "collection"),
    ("zeek_conn|vpcflow", r"conn:|flow:", r"^10\.\d+\.\d+\.\d+:(8080|4444|1337|9001)\b", "T1571", "command-and-control"),
    ("vpcflow", r"flow:REJECT", r"^10\.", "T1021", "lateral-movement"),
]


def map_event(e: Event) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Techniques and tactics for an event: Wazuh's own mapping first, then ours."""
    techs, tacs = list(e.mitre), [t.replace("_", "-") for t in e.tactics]
    for src, act, obj, tech, tac in RULES:
        if re.fullmatch(src, e.source) and re.search(act, e.action) and re.search(obj, e.obj, re.I):
            if tech not in techs:
                techs.append(tech)
            if tac not in tacs:
                tacs.append(tac)
            break
    return tuple(techs), tuple(tacs)
