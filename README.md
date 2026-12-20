# placement-ztcg-internship

Week 1 security lab: repo hygiene, secret-scanning, disclosure policy,
and a deterministic synthetic SIEM log generator.

## Contents
- `.gitignore` — hardened ignore rules for `.env`, PEM keys, bearer tokens
- `.gitleaks.toml` — secret-scan rules (bearer, PEM, AWS, generic keys)
- `SECURITY.md` — disclosure policy, scope, SLA
- `scripts/generate_siem_logs.py` — deterministic log generator

## Quickstart

```bash
git clone https://github.com/sohanakhan45566-sudo/placement-ztcg-internship
cd placement-ztcg-internship
