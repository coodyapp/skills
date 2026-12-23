# Security Policy

Treat every agent skill as untrusted code until reviewed.

## Reporting a Vulnerability or Malicious Skill

If you find a malicious pattern, prompt injection, bypass in `scripts/scan-skills.mjs`, or a compromised skill in this repository:

- **Do not open a public issue with exploit details.**
- Email **augusto@coody.me** with the skill slug, commit SHA, and static findings (do not attach live executables).

## Automated Defenses

This repository enforces:

- No external URL/host indexing (`surge.sh`, `trycloudflare.com`, `lhr.life`, `loca.lt`, `pinggy.net`).
- No vendored `node_modules/`, binaries, archives, symlinks, or default `scripts/`.
- Zero execution of submitted code in CI (`pull_request` only, never `pull_request_target`).
- Pre-merge static scanning (`scripts/scan-skills.mjs`) + daily scheduled rescans of all existing skills.
- Mandatory manual review via `.github/CODEOWNERS`.
- Immediate revocation via `revoked.json` and SHA-256 verification via `catalog.json`.
