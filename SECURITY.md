# Security Policy

## Scope

### In Scope
- `placement-ztcg-internship` repository contents
- `.gitleaks.toml` and `.gitignore` hardening rules
- `scripts/generate_siem_logs.py` synthetic log generator

### Out of Scope
- Third-party services and dependencies
- Production ZTCG systems
- Any real user data (none should exist in this repo)

## Reporting a Vulnerability

**Do not open public GitHub issues for security problems.**

Preferred channel — GitHub Security Advisories:
1. Open the **Security** tab → **Report a vulnerability**
2. Provide: description, reproduction steps, impact, suggested fix
3. Prefix the title with `[SECURITY]`

Fallback: email `security@ztcg.example` (placeholder)

## SLA

| Severity | First Response | Fix Target |
|----------|----------------|------------|
| Critical | 24 hours       | 72 hours   |
| High     | 48 hours       | 7 days     |
| Medium   | 5 days         | 30 days    |
| Low      | 10 days        | 90 days    |

## Coordinated Disclosure
- 90-day coordinated disclosure window.
- Reporters credited unless anonymity requested.
- No public disclosure before a fix is deployed.

## Safe Harbor
Good-faith research following this policy will not result in legal action.
