#!/usr/bin/env bash
# Runs ON lab-wazuh (sent by scripts/export-run.sh). Cuts one run's events out of
# Wazuh's JSON archive and alerts, and uploads them to S3 for chainhunt.
# Needs: RUN_ID, RUN_KIND, START, END (ISO 8601 UTC), LOGS_BUCKET, AWS_REGION. Optional: SCENARIO.
set -euo pipefail
: "${RUN_ID:?}" "${RUN_KIND:?}" "${START:?}" "${END:?}" "${LOGS_BUCKET:?}" "${AWS_REGION:?}"
out=/var/tmp/lab-runs/$RUN_ID; rm -rf "$out"; mkdir -p "$out"

# Let Wazuh finish writing the last events of the run.
sleep "${SETTLE_SECONDS:-60}"

python3 - "$out" <<'PY'
import datetime as dt, glob, gzip, hashlib, json, os, sys, collections
out = sys.argv[1]
env = os.environ
start = dt.datetime.fromisoformat(env["START"].replace("Z", "+00:00"))
end = dt.datetime.fromisoformat(env["END"].replace("Z", "+00:00"))

def ts(event):
    # Wazuh writes e.g. 2026-12-16T17:00:00.123+0000
    raw = event.get("timestamp", "")
    try:
        return dt.datetime.strptime(raw, "%Y-%m-%dT%H:%M:%S.%f%z")
    except ValueError:
        return None

def files(kind):
    base = f"/var/ossec/logs/{kind}"
    rotated = sorted(glob.glob(f"{base}/*/*/ossec-{'alerts' if kind == 'alerts' else 'archive'}-*.json.gz"))
    current = f"{base}/{kind}.json"
    # Only rotated files from the run's days (plus one day either side) need reading.
    days = {(start + dt.timedelta(days=d)).strftime("%d") for d in range(-1, (end - start).days + 2)}
    keep = [f for f in rotated if f.rsplit("-", 1)[-1][:2] in days and os.path.getmtime(f) >= start.timestamp() - 86400]
    return keep + [current]

def cut(kind):
    counts = collections.Counter()
    path = f"{out}/{kind}.jsonl.gz"
    seen = 0
    with gzip.open(path, "wt") as w:
        for f in files(kind):
            opener = gzip.open if f.endswith(".gz") else open
            with opener(f, "rt", errors="replace") as r:
                for line in r:
                    try:
                        e = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    t = ts(e)
                    if t is None or not (start <= t <= end):
                        continue
                    w.write(line if line.endswith("\n") else line + "\n")
                    seen += 1
                    src = (e.get("decoder", {}).get("name") or e.get("data", {}).get("integration")
                           or e.get("location", "unknown"))
                    counts[f'{e.get("agent", {}).get("name", "?")}/{src}'] += 1
    return path, seen, counts

manifest = {
    "run_id": env["RUN_ID"], "kind": env["RUN_KIND"], "scenario": env.get("SCENARIO") or None,
    "started_at": env["START"], "ended_at": env["END"],
    "exported_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
    "wazuh_version": open("/var/ossec/VERSION").read().strip() if os.path.exists("/var/ossec/VERSION") else None,
    "files": {},
}
for kind in ("archives", "alerts"):
    path, n, counts = cut(kind)
    manifest["files"][os.path.basename(path)] = {
        "events": n,
        "sha256": hashlib.sha256(open(path, "rb").read()).hexdigest(),
        "by_agent_and_source": dict(counts.most_common()),
    }
json.dump(manifest, open(f"{out}/manifest.json", "w"), indent=2)
print(json.dumps({k: v["events"] for k, v in manifest["files"].items()}))
PY

aws s3 cp --recursive --only-show-errors --region "$AWS_REGION" "$out" "s3://${LOGS_BUCKET}/exports/${RUN_ID}/"
rm -rf "$out"
echo "uploaded s3://.../exports/${RUN_ID}/"
