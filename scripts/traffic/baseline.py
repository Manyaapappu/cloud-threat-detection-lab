#!/usr/bin/env python3
"""Normal-looking activity on lab-app, so detections have a baseline to beat.

Mixes four kinds of benign behaviour at random intervals:
  * shoppers browsing and searching Juice Shop over HTTP
  * the app reading single customer rows from Postgres (how a real app would)
  * an admin running routine commands
  * DNS lookups and package index refreshes

Standard library only. Runs on lab-app as root via SSM.
Usage: baseline.py --minutes 90 [--seed 1]
"""
import argparse
import json
import os
import random
import subprocess
import time
import urllib.error
import urllib.request

APP = "http://localhost:3000"
SEARCH_TERMS = ["apple", "juice", "banana", "lemon", "melon", "tshirt", "mug", "sticker", "egg", "orange"]
ADMIN_COMMANDS = [
    ["uptime"], ["df", "-h", "/"], ["free", "-m"], ["systemctl", "status", "docker", "--no-pager"],
    ["docker", "ps"], ["journalctl", "-n", "20", "--no-pager"], ["ls", "-la", "/var/log"],
    ["ps", "aux"], ["ss", "-tln"], ["who"],
]
DOMAINS = ["github.com", "pypi.org", "ubuntu.com", "amazon.com", "wikipedia.org", "example.com"]


def http(path, data=None, token=None):
    req = urllib.request.Request(APP + path, method="POST" if data else "GET")
    req.add_header("User-Agent", random.choice([
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Safari/605.1.15",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0 Safari/537.36",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) Mobile/15E148",
    ]))
    if data is not None:
        req.add_header("Content-Type", "application/json")
        req.data = json.dumps(data).encode()
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, b""
    except OSError:
        return 0, b""


def shopper(state):
    http("/")
    http("/rest/products/search?q=" + random.choice(SEARCH_TERMS))
    http(f"/api/Products/{random.randint(1, 30)}")
    if state.get("token") is None:
        email, pw = state["email"], state["password"]
        http("/api/Users/", {"email": email, "password": pw, "passwordRepeat": pw,
                              "securityQuestion": {"id": 1}, "securityAnswer": "baseline"})
        code, body = http("/rest/user/login", {"email": email, "password": pw})
        if code == 200:
            state["token"] = json.loads(body)["authentication"]["token"]
    if state.get("token"):
        http("/rest/basket/1", token=state["token"])
        http("/api/Feedbacks/", token=state["token"])


def app_db_read(state):
    pw = state.get("db_password")
    if not pw:
        return
    cid = random.randint(1, 500)
    subprocess.run(
        ["psql", "-h", state["db_host"], "-U", "app_user", "-d", "corp", "-tAc",
         f"SELECT id, full_name, email FROM customers WHERE id = {cid};"],
        env={**os.environ, "PGPASSWORD": pw, "PGSSLMODE": "require"},
        capture_output=True, timeout=15,
    )


def admin(_state):
    subprocess.run(random.choice(ADMIN_COMMANDS), capture_output=True, timeout=30)


def dns(_state):
    subprocess.run(["getent", "hosts", random.choice(DOMAINS)], capture_output=True, timeout=10)


def packages(_state):
    subprocess.run(["apt-get", "update", "-qq"], capture_output=True, timeout=300)


ACTIONS = [(shopper, 55), (app_db_read, 25), (admin, 10), (dns, 9), (packages, 1)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--minutes", type=float, default=90)
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--db-host", default=os.environ.get("DB_HOST", "10.20.20.138"))
    args = ap.parse_args()
    rng_seed = args.seed if args.seed is not None else int(time.time())
    random.seed(rng_seed)

    state = {
        "email": f"shopper{rng_seed % 10000}@example.com",
        "password": f"Baseline-{rng_seed}!",
        "db_host": args.db_host,
        "db_password": os.environ.get("DB_PASSWORD"),
    }
    funcs, weights = zip(*ACTIONS)
    counts = {f.__name__: 0 for f in funcs}
    end = time.time() + args.minutes * 60
    while time.time() < end:
        action = random.choices(funcs, weights)[0]
        try:
            action(state)
            counts[action.__name__] += 1
        except Exception as exc:  # keep going: a baseline should not stop on one bad request
            print(f"{action.__name__} failed: {exc}")
        # Busy and quiet stretches, like real users.
        time.sleep(random.expovariate(1 / 4) if random.random() < 0.8 else random.uniform(20, 60))
    print(json.dumps({"seed": rng_seed, "minutes": args.minutes, "actions": counts}))


if __name__ == "__main__":
    main()
