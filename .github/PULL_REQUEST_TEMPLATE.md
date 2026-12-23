## Skill Submission Checklist

- [ ] Skill lives under `skills/<lowercase-slug>/SKILL.md` with allowed front-matter only (`name`, `description`, `version`, `author`, `tags`, `license`).
- [ ] No `node_modules/`, binaries, archives, symlinks, or unrequested `scripts/`.
- [ ] No instructions to execute scripts automatically on install/load or access credentials, browser data, wallets, SSH keys, or `.env` files.
- [ ] No external static-host or tunnel downloads (`surge.sh`, `trycloudflare.com`, `lhr.life`, `loca.lt`, `pinggy.net`).
- [ ] `node scripts/scan-skills.mjs` and `node --test` pass locally.

## Summary

Describe what this skill helps an agent do and when it should be triggered.
