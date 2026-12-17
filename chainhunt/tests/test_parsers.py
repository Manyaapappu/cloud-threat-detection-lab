from __future__ import annotations

from datetime import datetime, timezone

from chainhunt.inventory import Inventory, clean_ip
from chainhunt.loader import learn
from chainhunt.parsers import normalize, parse_wazuh_ts, shape, source_of, syslog_time

UTC = timezone.utc


def by_source(raws, inv, source):
    return [e for e in (normalize(r, inv) for r in raws) if e and e.source == source]


def test_every_fixture_has_a_source(raws):
    sources = {source_of(r) for r in raws}
    assert sources >= {"cloudtrail", "vpcflow", "guardduty", "auditd", "auth", "zeek_conn", "postgres", "web", "app_log", "osquery"}


def test_cloudtrail_uses_event_time_not_ingest_time(raws, inv):
    stop = next(e for e in by_source(raws, inv, "cloudtrail") if e.action == "aws:StopLogging")
    assert stop.ts == datetime(2026, 12, 17, 5, 14, 20, tzinfo=UTC)
    assert stop.seen > stop.ts  # Wazuh read it minutes later
    assert stop.principal == "sso:alice"
    assert stop.rule_id == "100110" and stop.rule_level == 12


def test_cloudtrail_instance_role_maps_to_host(raws, inv):
    gp = next(e for e in by_source(raws, inv, "cloudtrail") if e.action == "aws:GetParameter")
    assert gp.host == "lab-app"  # role session name is the instance ID
    assert gp.principal == "role:lab-server"
    assert "src=" in gp.key  # a server role calling from a new IP is its own behaviour


def test_cloudtrail_denied_call_shows_error(raws, inv):
    d = next(e for e in by_source(raws, inv, "cloudtrail") if "DescribeInstances" in e.action)
    assert d.action == "aws:DescribeInstances (Client.UnauthorizedOperation)"
    assert d.key.endswith("|err|src=203.0.113.4")


def test_vpcflow_header_row_is_skipped(raws, inv):
    header = next(r for r in raws if (r.get("data") or {}).get("aws", {}).get("srcaddr") == "srcaddr")
    assert normalize(header, inv) is None


def test_vpcflow_internal_flow(raws, inv):
    f = by_source(raws, inv, "vpcflow")[0]
    assert (f.src_ip, f.dst_ip, f.host) == ("10.20.10.16", "10.20.20.138", "lab-data")
    assert f.key == "flow|ACCEPT|lab-app|lab-data|8080"


def test_guardduty(raws, inv):
    g = by_source(raws, inv, "guardduty")[0]
    assert g.action == "guardduty:Stealth:IAMUser/CloudTrailLoggingDisabled"
    assert g.principal == "sso:alice"
    assert g.src_ip == "203.0.113.4"


def test_auditd_uses_audit_clock_and_command_line(raws, inv):
    find = next(e for e in by_source(raws, inv, "auditd") if e.action == "exec:find")
    assert find.ts.strftime("%H:%M:%S") == "05:26:29"
    assert "-exec /bin/bash" in find.obj
    assert find.key == "audit|lab-app|exec|find|user"


def test_auditd_login_uid_becomes_name_after_learning(raws, inv):
    learn(inv, raws)  # the useradd line says uid 1001 is deploy
    curl = next(e for e in by_source(raws, inv, "auditd") if e.action == "exec:curl")
    assert curl.principal == "lab-app/deploy"


def test_ssh_failed_and_accepted(raws, inv):
    auth = by_source(raws, inv, "auth")
    failed = next(e for e in auth if e.action == "ssh:failed")
    assert (failed.src_ip, failed.principal) == ("10.20.20.138", "lab-app/deploy")
    assert failed.key.endswith("|lab-data")  # far end is our own data server, not the internet
    assert any(e.action == "ssh:accepted" for e in auth)


def test_sudo_keeps_the_real_user(raws, inv):
    sudo = next(e for e in by_source(raws, inv, "auth") if e.action == "sudo")
    assert sudo.principal == "lab-app/deploy"
    assert sudo.obj.startswith("/usr/bin/find")


def test_zeek_conn(raws, inv):
    z = by_source(raws, inv, "zeek_conn")[0]
    assert (z.src_ip, z.dst_ip) == ("10.20.10.16", "10.20.20.138")
    assert z.key == "zeek|conn|lab-app|lab-data|8080"


def test_postgres_statement(raws, inv):
    p = by_source(raws, inv, "postgres")[0]
    assert p.principal == "lab-data/db:app_user"
    assert p.src_ip == "10.20.10.16"
    assert p.obj.startswith("COPY")


def test_web_sqli_marked(raws, inv):
    w = by_source(raws, inv, "web")[0]
    assert w.src_ip == "10.20.20.138"  # ::ffff: prefix removed
    assert w.key.endswith("|sqli")
    assert w.ts == datetime(2026, 12, 17, 5, 23, 31, tzinfo=UTC)


def test_shape_removes_values():
    assert shape("SELECT * FROM customers WHERE id = 42") == shape("SELECT * FROM customers WHERE id = 7")
    assert shape("name = 'alice'") == shape("name = 'bob'")


def test_syslog_time_year_rollover():
    seen = parse_wazuh_ts("2027-01-01T00:00:05.000+0000")
    assert syslog_time("Dec 31 23:59:59 host sshd[1]: x", seen) == datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC)


def test_clean_ip():
    assert clean_ip("::ffff:10.20.20.138") == "10.20.20.138"
    assert clean_ip("ec2.amazonaws.com") is None


def test_inventory_hostnames(inv: Inventory):
    assert inv.canon_host("ip-10-20-10-16") == "lab-app"
    assert inv.host_of_ip("10.20.20.138") == "lab-data"
    assert inv.host_of_ip("10.20.99.9") == "internal:10.20.99.9"
    assert inv.host_of_ip("203.0.113.4") is None


def test_bad_field_never_drops_event(inv):
    raw = {"timestamp": "2026-12-17T05:00:00.000+0000", "location": "Wazuh-AWS", "id": "1",
           "data": {"aws": {"source": "cloudtrail", "eventName": "X", "eventTime": "not a time"}}, "full_log": ""}
    e = normalize(raw, inv)
    assert e is not None and e.source == "other"
