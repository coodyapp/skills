# coody Skills

Curated, security-scanned agent skills for coding and AI workflows, maintained in the open at [github.com/coodyapp/skills](https://github.com/coodyapp/skills).

Every skill in this repository is reviewed **before** it enters `main`. Unlike open directories that index external static hosts or rank by anonymous install counts, **coody Skills** accepts no third-party URLs, executes no submitted code during scanning, and publishes pinned SHA-256 digests.

## Security Model

Created directly in response to supply-chain campaigns targeting agent skill directories (such as [LeaderboardCoup / skills.sh](https://vercel.com/kb/bulletin/security-bulletin-malicious-agent-skills-listed-on-skills-sh)):

1. **Single source of truth** — skills live here only; no `surge.sh`, tunnel, or external zip indexing.
2. **Strict file allowlist** — Markdown/text-only by default (`SKILL.md`, `references/**/*.md`, `templates/**/*`, `metadata.json`, `LICENSE`). `node_modules/`, binaries, archives, symlinks, minified JS, and `scripts/` are blocked by default.
3. **Zero-execution static analysis** — every PR runs `node scripts/scan-skills.mjs` checking front-matter allowlists, `! node ...` auto-run directives, install-time execution lures, prompt injection, `runInThisContext`/`inflateRawSync`/base64 blobs, self-modifying files, EtherHiding/C2 patterns, secret leaks, Unicode bidi controls, and high-entropy payloads.
4. **Human curation** — `main` requires passing security checks and explicit `CODEOWNERS` review.
5. **Pinned integrity** — `catalog.json` records each skill's commit SHA and deterministic SHA-256 file digests. `revoked.json` lists any removed skills.

## Structure

```text
skills/
  <slug>/
    SKILL.md          # Required: strict YAML front-matter + instructions
    references/*.md   # Optional supporting docs
    templates/*       # Optional plaintext templates
    metadata.json     # Optional structured metadata
    LICENSE           # Optional license text
scripts/
  scan-skills.mjs     # Zero-dependency static security scanner
  build-catalog.mjs   # Deterministic SHA-256 catalog generator
tests/
  scan-skills.test.mjs
revoked.json          # Revoked skill slugs + reasons
catalog.json          # Generated on main after merge
```

## Submitting a Skill

1. Fork this repository and add `skills/<your-slug>/SKILL.md` (lowercase `a-z`, `0-9`, `-`).
2. Keep front-matter strictly within `name`, `description`, `version`, `author`, `tags`, `license`.
3. Run the scanner and tests locally:
   ```bash
   node scripts/scan-skills.mjs
   node --test
   ```
4. Open a Pull Request. All automated checks must pass before manual review.

## Verifying a Skill Locally

Check `catalog.json` for the expected `sha256` digest of each file before placing a skill into your agent directory. Never run scripts bundled inside an unreviewed skill.
