#!/usr/bin/env python3
"""Runs ON the Wazuh server (sent by SSM). Waits until each expected rule has
fired after its technique started, or until the deadline, by polling the
Wazuh indexer (the API that stores alerts). Prints one JSON object.

Input: env WAIT_SPEC = JSON list of {"key": .., "start": ISO time, "rules": [ids]}, WAIT_MINUTES.
"""
import base64, json, os, ssl, subprocess, time, urllib.request

spec = json.loads(os.environ["WAIT_SPEC"])
deadline = time.time() + float(os.environ.get("WAIT_MINUTES", "35")) * 60
pw = subprocess.run(["aws", "ssm", "get-parameter", "--name", "/lab/wazuh/admin-password", "--with-decryption",
                     "--query", "Parameter.Value", "--output", "text"], capture_output=True, text=True, check=True).stdout.strip()
auth = "Basic " + base64.b64encode(f"admin:{pw}".encode()).decode()
ctx = ssl._create_unverified_context()  # indexer uses the installer's self-signed cert, on localhost only


def first_seen(rule, start):
    # "timestamp" is when Wazuh raised the alert, which can be long after the event
    # (e.g. Wazuh catching up on old CloudTrail files after a start). So also require
    # the CloudTrail event itself to be from this run: data.aws.eventTime >= start.
    q = {"size": 100, "sort": [{"timestamp": "asc"}],
         "_source": ["timestamp", "rule.id", "rule.level", "rule.description", "data.aws.eventTime"],
         "query": {"bool": {"filter": [{"term": {"rule.id": rule}}, {"range": {"timestamp": {"gte": start}}}]}}}
    req = urllib.request.Request("https://localhost:9200/wazuh-alerts-*/_search", json.dumps(q).encode(),
                                 {"Authorization": auth, "Content-Type": "application/json"})
    hits = json.load(urllib.request.urlopen(req, context=ctx, timeout=20))["hits"]["hits"]
    for h in hits:
        event_time = h["_source"].get("data", {}).get("aws", {}).get("eventTime")
        if event_time is None or event_time >= start:
            return h["_source"]
    return None


found = {}
while True:
    for t in spec:
        for r in t["rules"]:
            k = f'{t["key"]}|{r}'
            if k not in found:
                try:
                    hit = first_seen(r, t["start"])
                except Exception as e:  # indexer still starting: try again next round
                    hit = None
                    last_error = str(e)
                if hit:
                    found[k] = hit
    if len(found) == sum(len(t["rules"]) for t in spec) or time.time() > deadline:
        break
    time.sleep(30)
print(json.dumps({"found": found}))
