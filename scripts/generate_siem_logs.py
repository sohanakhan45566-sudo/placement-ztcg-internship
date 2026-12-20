#!/usr/bin/env python3
"""Deterministic synthetic SIEM log generator.

Generates three event classes:
  - normal        : baseline authenticated traffic
  - auth_failure  : brute-force / bad creds
  - idor_probe    : sequential-id enumeration attempts

Output is JSONL. Same --seed => byte-identical output.
"""
import argparse
import json
import os
import random
from datetime import datetime, timedelta, timezone

USERS = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi"]
NORMAL_PATHS = [
    "/api/v1/users/me", "/api/v1/orders", "/api/v1/products",
    "/health", "/api/v1/search?q=widget",
]
NORMAL_METHODS = ["GET", "GET", "GET", "POST"]
NORMAL_UAS = [
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 Safari/605.1.15",
]
ATTACK_UAS = ["curl/8.4.0", "python-requests/2.31.0", "Go-http-client/1.1"]
PRIV_IPS = [f"10.0.0.{i}" for i in range(2, 20)]
EXT_IPS = ["203.0.113.45", "198.51.100.23", "192.0.2.77"]


def make_event(rng, kind, base_time, idx):
    ts = base_time + timedelta(seconds=idx * rng.randint(1, 5))
    ts_iso = ts.strftime("%Y-%m-%dT%H:%M:%SZ")

    if kind == "normal":
        return {
            "ts": ts_iso,
            "event": "normal",
            "user": rng.choice(USERS),
            "src_ip": rng.choice(PRIV_IPS),
            "path": rng.choice(NORMAL_PATHS),
            "status": rng.choice([200, 200, 200, 201, 204]),
            "method": rng.choice(NORMAL_METHODS),
            "ua": rng.choice(NORMAL_UAS),
        }
    if kind == "auth_failure":
        return {
            "ts": ts_iso,
            "event": "auth_failure",
            "user": rng.choice(USERS),
            "src_ip": rng.choice(EXT_IPS),
            "path": "/api/v1/auth/login",
            "status": 401,
            "method": "POST",
            "ua": rng.choice(ATTACK_UAS),
            "reason": rng.choice(
                ["bad_password", "unknown_user", "locked_out", "expired_token"]
            ),
        }
    # idor_probe
    return {
        "ts": ts_iso,
        "event": "idor_probe",
        "user": rng.choice(USERS),
        "src_ip": rng.choice(EXT_IPS),
        "path": f"/api/v1/users/{rng.randint(1, 999)}",
        "status": rng.choice([403, 404, 200]),
        "method": "GET",
        "ua": rng.choice(ATTACK_UAS),
        "note": "sequential-id enumeration",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--count", type=int, default=500)
    ap.add_argument("--out", default="logs/siem.jsonl")
    ap.add_argument(
        "--weights",
        default="normal:0.7,auth_failure:0.2,idor_probe:0.1",
        help="event weights, comma separated",
    )
    args = ap.parse_args()

    rng = random.Random(args.seed)
    weights = {p.split(":")[0].strip(): float(p.split(":")[1]) for p in args.weights.split(",")}
    kinds = list(weights.keys())
    kind_weights = [weights[k] for k in kinds]

    base_time = datetime(2025, 1, 15, 10, 0, 0, tzinfo=timezone.utc)
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)

    with open(args.out, "w") as f:
        for i in range(args.count):
            kind = rng.choices(kinds, weights=kind_weights, k=1)[0]
            f.write(json.dumps(make_event(rng, kind, base_time, i), sort_keys=True) + "\n")

    print(f"Wrote {args.count} events to {args.out} (seed={args.seed})")


if __name__ == "__main__":
    main()
