#!/usr/bin/env node
/**
 * Generates catalog.json with pinned commit SHA and deterministic SHA-256
 * digests for every approved, non-revoked skill in skills/.
 * Refuses to emit a catalog if scripts/scan-skills.mjs finds any blocker.
 */

import { execSync } from "node:child_process"
import crypto from "node:crypto"
import fs from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"

import { parseFrontmatter, scanSkillsDirectory } from "./scan-skills.mjs"

function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex")
}

function listFilesSorted(dir, prefix = "") {
  const out = []
  for (const name of fs.readdirSync(dir).sort()) {
    const full = path.join(dir, name)
    const rel = prefix ? `${prefix}/${name}` : name
    const stat = fs.lstatSync(full)
    if (stat.isDirectory()) out.push(...listFilesSorted(full, rel))
    else if (stat.isFile()) out.push({ full, rel })
  }
  return out
}

function resolveCommit(rootDir) {
  if (process.env.GITHUB_SHA) return process.env.GITHUB_SHA
  try {
    return execSync("git rev-parse HEAD", {
      cwd: rootDir,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim()
  } catch {
    return "uncommitted"
  }
}

export function buildCatalog(rootDir, options = {}) {
  const skillsDir = path.join(rootDir, "skills")
  const revokedPath = path.join(rootDir, "revoked.json")
  const report = scanSkillsDirectory(skillsDir, {
    allowScripts: Boolean(options.allowScripts),
  })
  if (!report.ok) {
    throw new Error(
      `Refusing to build catalog: scanner blocked ${report.blocked} finding(s).`
    )
  }

  let revokedSet = new Set()
  if (fs.existsSync(revokedPath)) {
    const parsed = JSON.parse(fs.readFileSync(revokedPath, "utf8"))
    if (Array.isArray(parsed.revoked)) {
      revokedSet = new Set(
        parsed.revoked.map((item) =>
          typeof item === "string" ? item : item?.slug
        )
      )
    }
  }

  const commit = resolveCommit(rootDir)
  const skills = []

  for (const slug of report.skills) {
    if (revokedSet.has(slug)) continue
    const skillDir = path.join(skillsDir, slug)
    const files = listFilesSorted(skillDir)
    const skillMdPath = path.join(skillDir, "SKILL.md")
    const fm = parseFrontmatter(fs.readFileSync(skillMdPath, "utf8"))
    const meta = fm.ok ? fm.data : {}

    const fileEntries = files.map(({ full, rel }) => {
      const buf = fs.readFileSync(full)
      return {
        path: rel,
        size: buf.length,
        sha256: sha256(buf),
      }
    })

    // Deterministic aggregate digest covering sorted file paths + hashes.
    const digestInput = fileEntries
      .map((f) => `${f.path}:${f.sha256}`)
      .join("\n")

    const tags = meta.tags
      ? meta.tags
          .split(",")
          .map((t) => t.trim())
          .filter(Boolean)
      : []

    skills.push({
      slug,
      name: meta.name ?? slug,
      description: meta.description ?? "",
      version: meta.version ?? "1.0.0",
      author: meta.author ?? "coody",
      license: meta.license ?? "",
      tags,
      commit,
      sha256: sha256(Buffer.from(digestInput, "utf8")),
      files: fileEntries,
      url: `https://github.com/coodyapp/skills/tree/${commit}/skills/${slug}`,
      rawSkillMd: `https://raw.githubusercontent.com/coodyapp/skills/${commit}/skills/${slug}/SKILL.md`,
    })
  }

  return {
    version: 1,
    repository: "https://github.com/coodyapp/skills",
    commit,
    rankingPolicy: "curated-no-telemetry",
    revoked: Array.from(revokedSet).filter(Boolean),
    skills,
  }
}

function main() {
  const rootDir = process.cwd()
  const outIdx = process.argv.indexOf("--out")
  const outPath =
    outIdx >= 0 && process.argv[outIdx + 1]
      ? path.resolve(process.argv[outIdx + 1])
      : path.join(rootDir, "catalog.json")

  const catalog = buildCatalog(rootDir)
  fs.writeFileSync(outPath, JSON.stringify(catalog, null, 2) + "\n")
  console.log(
    `Built catalog with ${catalog.skills.length} curated skill(s) at ${outPath}`
  )
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)
if (isMain) main()
