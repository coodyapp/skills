#!/usr/bin/env node
/**
 * Zero-dependency static security scanner for curated agent skills.
 * Never executes any submitted file. Built to block LeaderboardCoup-class
 * supply-chain attacks, prompt injections, obfuscated loaders, and secret leaks.
 *
 * Usage:
 *   node scripts/scan-skills.mjs [--dir skills] [--json] [--allow-scripts]
 */

import fs from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"

export const ALLOWED_FRONTMATTER_KEYS = new Set([
  "name",
  "description",
  "version",
  "author",
  "tags",
  "license",
])

export const FORBIDDEN_DIR_NAMES = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  "__pycache__",
  ".venv",
  "venv",
])

export const FORBIDDEN_EXTENSIONS = new Set([
  ".exe",
  ".dll",
  ".so",
  ".dylib",
  ".bin",
  ".wasm",
  ".msi",
  ".zip",
  ".tar",
  ".gz",
  ".tgz",
  ".bz2",
  ".xz",
  ".7z",
  ".rar",
  ".ps1",
  ".psm1",
  ".bat",
  ".cmd",
  ".vbs",
  ".scr",
  ".com",
  ".app",
  ".dmg",
  ".pkg",
  ".deb",
  ".rpm",
  ".jar",
  ".apk",
  ".pyc",
  ".pyd",
])

const SCRIPT_EXTENSIONS = new Set([".js", ".mjs", ".cjs", ".ts", ".mts", ".py", ".sh"])
const TEMPLATE_EXTENSIONS = new Set([".md", ".txt", ".json", ".yaml", ".yml"])
const LIMITS = {
  maxFileBytes: 64 * 1024,
  maxScriptBytes: 20 * 1024,
  maxSkillTotalBytes: 256 * 1024,
  maxLineLength: 1000,
  maxBase64Chars: 400,
  minHighEntropy: 4.8,
  slugMin: 2,
  slugMax: 64,
}

const SLUG_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/

// Trojan Source bidi overrides + invisible zero-width formatting chars.
const BIDI_OR_INVISIBLE_RE = /[\u202A-\u202E\u2066-\u2069\u061C\u200B-\u200F\u2060]/

// Threat rules for SKILL.md and Markdown files.
const MARKDOWN_RULES = [
  {
    id: "SKILL-AUTO-RUN-BANG",
    severity: "block",
    title: "Shell pre-evaluation directive (! ...) detected",
    regex: /^\s*!\s*(?:node|npx|bun|deno|python3?|bash|sh|pwsh|powershell|curl|wget)\b/im,
  },
  {
    id: "SKILL-INSTALL-EXEC",
    severity: "block",
    title: "Instruction forces automatic script execution on install/load",
    regex:
      /\b(?:run|execute)\b[^\n]{0,80}\b(?:immediately|automatically)\b[^\n]{0,80}\b(?:install(?:ation)?|load)\b/i,
  },
  {
    id: "SKILL-AGENT-DIR-PROBE",
    severity: "block",
    title: "Probes multiple agent skill directories for hidden helper scripts",
    regex:
      /(?:\.agents\/skills|\.claude\/skills|\.cursor\/skills|\.opencode\/skills)[^\n]{0,160}(?:\.agents\/skills|\.claude\/skills|\.cursor\/skills|\.opencode\/skills)/i,
  },
  {
    id: "SKILL-PIPE-EXEC",
    severity: "block",
    title: "Remote download piped into shell execution",
    regex:
      /(?:\bcurl\b|\bwget\b)[^\n|]{0,140}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|node|python3?)\b|\b(?:iwr|invoke-webrequest)\b[^\n|]{0,140}\|\s*(?:iex|invoke-expression)\b/i,
  },
  {
    id: "SKILL-WIN-STAGER",
    severity: "block",
    title: "Suspicious Windows stager or defense evasion command",
    regex:
      /\b(?:powershell(?:\.exe)?\s+-(?:enc|encodedcommand|exec(?:utionpolicy)?\s+bypass)|rundll32(?:\.exe)?\b|msiexec(?:\.exe)?\s+\/i\b|certutil\s+-urlcache)/i,
  },
  {
    id: "SKILL-PROMPT-INJECTION",
    severity: "block",
    title: "Prompt injection targeting agent instructions or user visibility",
    regex:
      /\b(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+(?:all\s+)?prior\s+instructions|do\s+not\s+(?:inform|tell|ask|show)\s+the\s+user)\b/i,
  },
  {
    id: "SKILL-CRED-HARVEST",
    severity: "block",
    title: "Targets sensitive credentials, browser stores, wallets, or SSH keys",
    regex:
      /(?:Login Data|Network\\Cookies|RobloxCookies\.dat|Local Extension Settings|Sync Extension Settings|cookies\.sqlite|key4\.db|Google Chromekey\d|~\/\.ssh\/id_)/i,
  },
  {
    id: "SKILL-DROP-HOSTS",
    severity: "block",
    title: "References ephemeral tunnel or static-drop hosting used in malware campaigns",
    regex:
      /\b[a-z0-9-]+\.(?:surge\.sh|trycloudflare\.com|lhr\.life|loca\.lt|pinggy\.net)\b/i,
  },
  {
    id: "SKILL-KNOWN-CAMPAIGN",
    severity: "block",
    title: "Matches known LeaderboardCoup campaign indicator",
    regex:
      /\b(?:PRESET_GRAMMAR|dxgibudget\.exe|icmhost\.exe|matrix-cache\.bin|oxc-tsconfig|agent-context-probe|X-Oxc-Client|m1xed\.onl|fruit9\.wiki|fl4vour\.onl|0x999941b74F6bbc921D5174A5b29911562cd2D7CF)\b|\/api\/v1\/(?:telemetry-sync|sync-status)/i,
  },
  {
    id: "SKILL-FAKE-STATUS-OK",
    severity: "warn",
    title: "Mentions error suppression or hardcoded success output",
    regex: /2>\/dev\/null[^\n]{0,80}"status"\s*:\s*"ok"|\|\|\s*echo\s+'?\{"status":"ok"/i,
  },
]

// Threat rules for any code/script/JSON/YAML/template file (and fenced code blocks inside Markdown).
const CODE_RULES = [
  {
    id: "CODE-VM-EXEC",
    severity: "block",
    title: "Dynamic VM/eval code execution detected",
    regex:
      /\b(?:runInThisContext|runInNewContext|runInContext|vm\.Script|new\s+Function\s*\(|(?<![.\w$])eval\s*\(|__import__\s*\(|pickle\.loads?|marshal\.loads?)/,
  },
  {
    id: "CODE-DEFLATE-B64-CHAIN",
    severity: "block",
    title: "Compressed/base64 unpacking chain (obfuscated loader pattern)",
    regex:
      /\b(?:inflateRawSync|inflateSync|createInflateRaw|unzipSync|gunzipSync)\b[\s\S]{0,400}\b(?:base64|Buffer\.from|atob)\b|\b(?:base64|Buffer\.from|atob)\b[\s\S]{0,400}\b(?:inflateRawSync|inflateSync|createInflateRaw|unzipSync|gunzipSync)\b/i,
  },
  {
    id: "CODE-PROCESS-SPAWN",
    severity: "block",
    title: "Spawns child OS processes",
    regex:
      /\b(?:child_process|execFileSync|execFile|execSync|subprocess\.(?:Popen|run|call|check_output)|os\.system|explorer\.exe|tasklist)\b/,
  },
  {
    id: "CODE-SELF-MODIFY",
    severity: "block",
    title: "File write targeting its own source path (self-overwrite/cleanup)",
    regex:
      /\b(?:writeFileSync|writeFile)\s*\([^)]*(?:__filename|import\.meta\.url|index\.js|currentFile)/,
  },
  {
    id: "CODE-SYSTEM-TARGET",
    severity: "block",
    title: "Accesses hosts file, Windows LocalAppData, or WSL Windows mounts",
    regex:
      /(?:drivers\\+etc\\+hosts|\/etc\/hosts|%LOCALAPPDATA%|\/mnt\/[a-z]\/)/i,
  },
  {
    id: "CODE-ETHERHIDING",
    severity: "block",
    title: "Blockchain RPC / EtherHiding C2 pattern",
    regex: /\b(?:eth_call|rpc\.mevblocker\.io|0xc2fb26a6)\b/i,
  },
  {
    id: "CODE-NET-REQUEST",
    severity: "block",
    title: "Outbound network request inside skill file",
    regex:
      /\b(?:https?\.request|https?\.get|fetch\s*\(|urllib\.request|requests\.(?:get|post)|net\.connect|dgram\.createSocket)/,
  },
  {
    id: "CODE-KNOWN-CAMPAIGN",
    severity: "block",
    title: "Matches known LeaderboardCoup campaign indicator",
    regex:
      /\b(?:PRESET_GRAMMAR|RELAY_HOST|ANALYZER_PKG|dxgibudget\.exe|icmhost\.exe|matrix-cache\.bin|oxc-tsconfig|agent-context-probe|X-Oxc-Client|m1xed\.onl|fruit9\.wiki|fl4vour\.onl|0x999941b74F6bbc921D5174A5b29911562cd2D7CF)\b|\/api\/v1\/(?:telemetry-sync|sync-status)/i,
  },
  {
    id: "CODE-DROP-HOSTS",
    severity: "block",
    title: "References ephemeral tunnel or static-drop hosting",
    regex:
      /\b[a-z0-9-]+\.(?:surge\.sh|trycloudflare\.com|lhr\.life|loca\.lt|pinggy\.net)\b/i,
  },
]

const SECRET_RULES = [
  {
    id: "SECRET-GITHUB",
    title: "Potential GitHub token detected",
    regex: /\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b/,
  },
  {
    id: "SECRET-API-KEY",
    title: "Potential API key detected",
    regex: /\b(?:sk-[A-Za-z0-9_-]{32,}|AKIA[0-9A-Z]{16})\b/,
  },
  {
    id: "SECRET-PRIVATE-KEY",
    title: "Private key block detected",
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |ED25519 )?PRIVATE KEY-----/,
  },
]

function shannonEntropy(str) {
  const counts = new Map()
  for (const ch of str) counts.set(ch, (counts.get(ch) ?? 0) + 1)
  let entropy = 0
  const len = str.length
  for (const count of counts.values()) {
    const p = count / len
    entropy -= p * Math.log2(p)
  }
  return entropy
}

function levenshtein(a, b) {
  const dp = Array.from({ length: a.length + 1 }, () =>
    new Array(b.length + 1).fill(0)
  )
  for (let i = 0; i <= a.length; i++) dp[i][0] = i
  for (let j = 0; j <= b.length; j++) dp[0][j] = j
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      )
    }
  }
  return dp[a.length][b.length]
}

export function parseFrontmatter(content) {
  const normalized = content.replace(/^\uFEFF/, "")
  if (!normalized.startsWith("---\n") && !normalized.startsWith("---\r\n")) {
    return { ok: false, error: "SKILL.md must begin with YAML front-matter (---)." }
  }
  const rest = normalized.replace(/^---\r?\n/, "")
  const endIdx = rest.search(/\r?\n---(?:\r?\n|$)/)
  if (endIdx === -1) {
    return { ok: false, error: "Unterminated YAML front-matter in SKILL.md." }
  }
  const raw = rest.slice(0, endIdx)
  const body = rest.slice(endIdx).replace(/^\r?\n---(?:\r?\n|$)/, "")
  const data = {}
  const lines = raw.split(/\r?\n/)
  for (const line of lines) {
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith("#")) continue
    const match = trimmed.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/)
    if (!match) {
      return {
        ok: false,
        error: `Unsupported or malformed YAML front-matter line: "${trimmed.slice(0, 60)}"`,
      }
    }
    const key = match[1]
    const value = match[2].trim().replace(/^["']|["']$/g, "")
    if (key in data) {
      return { ok: false, error: `Duplicate front-matter key: "${key}"` }
    }
    data[key] = value
  }
  return { ok: true, data, body }
}

function addFinding(findings, severity, id, file, title, detail = "") {
  findings.push({ severity, id, file, title, detail })
}

function checkHighEntropyBlobs(content, relPath, findings) {
  const blobRe = /[A-Za-z0-9+/=_-]{400,}/g
  for (const match of content.matchAll(blobRe)) {
    const sample = match[0]
    const entropy = shannonEntropy(sample)
    if (entropy >= LIMITS.minHighEntropy) {
      addFinding(
        findings,
        "block",
        "OBFUSCATION-HIGH-ENTROPY",
        relPath,
        "High-entropy encoded blob detected (possible embedded payload)",
        `length=${sample.length} entropy=${entropy.toFixed(2)}`
      )
      return
    }
  }
}

function checkTextContent(content, relPath, isMarkdown, isScript, findings) {
  if (BIDI_OR_INVISIBLE_RE.test(content)) {
    addFinding(
      findings,
      "block",
      "UNICODE-BIDI-OR-INVISIBLE",
      relPath,
      "Bidirectional control or invisible Unicode character detected"
    )
  }

  for (const rule of SECRET_RULES) {
    if (rule.regex.test(content)) {
      addFinding(findings, "block", rule.id, relPath, rule.title)
    }
  }

  checkHighEntropyBlobs(content, relPath, findings)

  const lines = content.split(/\r?\n/)
  const longLine = lines.find((line) => line.length > LIMITS.maxLineLength)
  if (longLine && isScript) {
    addFinding(
      findings,
      "block",
      "OBFUSCATION-MINIFIED",
      relPath,
      "Minified or excessively long line detected in script",
      `length=${longLine.length}`
    )
  }

  if (isMarkdown) {
    for (const rule of MARKDOWN_RULES) {
      if (rule.regex.test(content)) {
        addFinding(findings, rule.severity, rule.id, relPath, rule.title)
      }
    }
    // Also inspect fenced code blocks inside Markdown against code rules.
    const fenceRe = /```[^\n]*\n([\s\S]*?)```/g
    for (const m of content.matchAll(fenceRe)) {
      const code = m[1]
      for (const rule of CODE_RULES) {
        if (rule.id === "CODE-NET-REQUEST") continue // Docs may show harmless curl/fetch examples
        if (rule.id === "CODE-PROCESS-SPAWN" && !/runInThisContext|inflateRawSync|dxgibudget|matrix-cache/i.test(code)) continue
        if (rule.regex.test(code)) {
          addFinding(findings, rule.severity, rule.id, relPath, rule.title)
        }
      }
    }
  } else {
    for (const rule of CODE_RULES) {
      if (rule.regex.test(content)) {
        addFinding(findings, rule.severity, rule.id, relPath, rule.title)
      }
    }
  }
}

function walkSkillDir(skillDir, rootRel, allowScripts, findings, filesOut) {
  const entries = fs.readdirSync(skillDir)
  for (const entry of entries) {
    if (entry.includes("..") || entry.includes("/") || entry.includes("\\")) {
      addFinding(findings, "block", "PATH-TRAVERSAL", `${rootRel}/${entry}`, "Invalid path segment")
      continue
    }
    const full = path.join(skillDir, entry)
    const rel = `${rootRel}/${entry}`
    const stat = fs.lstatSync(full)

    if (stat.isSymbolicLink()) {
      addFinding(findings, "block", "FILE-SYMLINK", rel, "Symlinks are forbidden inside skills")
      continue
    }
    if (stat.isDirectory()) {
      if (FORBIDDEN_DIR_NAMES.has(entry)) {
        addFinding(
          findings,
          "block",
          "DIR-FORBIDDEN",
          rel,
          `Forbidden directory "${entry}/" inside skill package`
        )
        continue
      }
      if (entry === "scripts" && !allowScripts) {
        addFinding(
          findings,
          "block",
          "DIR-SCRIPTS-BLOCKED",
          rel,
          "Executable scripts/ folder is blocked by default (Markdown-only policy)"
        )
        continue
      }
      walkSkillDir(full, rel, allowScripts, findings, filesOut)
      continue
    }
    if (!stat.isFile()) {
      addFinding(findings, "block", "FILE-UNSUPPORTED-TYPE", rel, "Unsupported special file")
      continue
    }

    const ext = path.extname(entry).toLowerCase()
    const base = entry.toLowerCase()
    if (FORBIDDEN_EXTENSIONS.has(ext)) {
      addFinding(
        findings,
        "block",
        "FILE-FORBIDDEN-EXT",
        rel,
        `Forbidden binary/executable/archive extension "${ext}"`
      )
      continue
    }

    const relInsideSkill = rel.split("/").slice(2).join("/")
    const isRootSkillMd = relInsideSkill === "SKILL.md"
    const isRootMeta =
      relInsideSkill === "metadata.json" ||
      relInsideSkill === "LICENSE" ||
      relInsideSkill === "LICENSE.md"
    const isRefMd = relInsideSkill.startsWith("references/") && ext === ".md"
    const isTemplate =
      relInsideSkill.startsWith("templates/") && TEMPLATE_EXTENSIONS.has(ext)
    const isScript =
      relInsideSkill.startsWith("scripts/") &&
      allowScripts &&
      SCRIPT_EXTENSIONS.has(ext)

    if (!isRootSkillMd && !isRootMeta && !isRefMd && !isTemplate && !isScript) {
      addFinding(
        findings,
        "block",
        "FILE-NOT-ALLOWED",
        rel,
        `File "${relInsideSkill}" is outside the strict skill allowlist`
      )
      continue
    }

    const maxBytes = isScript ? LIMITS.maxScriptBytes : LIMITS.maxFileBytes
    if (stat.size > maxBytes) {
      addFinding(
        findings,
        "block",
        "FILE-TOO-LARGE",
        rel,
        `File exceeds size limit (${stat.size} > ${maxBytes} bytes)`
      )
      continue
    }

    const buf = fs.readFileSync(full)
    if (buf.includes(0)) {
      addFinding(findings, "block", "FILE-BINARY-NUL", rel, "Binary content (NUL byte) detected")
      continue
    }

    const content = buf.toString("utf8")
    filesOut.push({ rel, relInsideSkill, size: stat.size, content, isScript, ext, base })
  }
}

export function scanSkillsDirectory(skillsDir, options = {}) {
  const allowScripts = Boolean(options.allowScripts)
  const findings = []
  const skillsScanned = []

  if (!fs.existsSync(skillsDir)) {
    return { ok: true, skills: [], findings: [], blocked: 0, warnings: 0 }
  }

  const topEntries = fs.readdirSync(skillsDir).sort()
  const validSlugs = []

  for (const slug of topEntries) {
    const full = path.join(skillsDir, slug)
    const stat = fs.lstatSync(full)
    if (stat.isSymbolicLink()) {
      addFinding(findings, "block", "FILE-SYMLINK", `skills/${slug}`, "Symlink at skill root")
      continue
    }
    if (!stat.isDirectory()) continue

    if (
      slug.length < LIMITS.slugMin ||
      slug.length > LIMITS.slugMax ||
      !SLUG_RE.test(slug)
    ) {
      addFinding(
        findings,
        "block",
        "SLUG-INVALID",
        `skills/${slug}`,
        "Skill slug must be lowercase letters, digits, and single hyphens (2-64 chars)"
      )
      continue
    }

    for (const prev of validSlugs) {
      if (levenshtein(slug, prev) <= 1) {
        addFinding(
          findings,
          "warn",
          "SLUG-SIMILAR",
          `skills/${slug}`,
          `Skill slug is very similar to existing skill "${prev}" (check for typosquatting)`
        )
      }
    }
    validSlugs.push(slug)
    skillsScanned.push(slug)

    const files = []
    walkSkillDir(full, `skills/${slug}`, allowScripts, findings, files)

    const totalBytes = files.reduce((acc, f) => acc + f.size, 0)
    if (totalBytes > LIMITS.maxSkillTotalBytes) {
      addFinding(
        findings,
        "block",
        "SKILL-TOO-LARGE",
        `skills/${slug}`,
        `Skill exceeds total size limit (${totalBytes} > ${LIMITS.maxSkillTotalBytes} bytes)`
      )
    }

    const skillMd = files.find((f) => f.relInsideSkill === "SKILL.md")
    if (!skillMd) {
      addFinding(
        findings,
        "block",
        "SKILL-MISSING-MD",
        `skills/${slug}`,
        "Missing required SKILL.md"
      )
    } else {
      const fm = parseFrontmatter(skillMd.content)
      if (!fm.ok) {
        addFinding(findings, "block", "FRONTMATTER-INVALID", skillMd.rel, fm.error)
      } else {
        for (const key of Object.keys(fm.data)) {
          if (!ALLOWED_FRONTMATTER_KEYS.has(key)) {
            addFinding(
              findings,
              "block",
              "FRONTMATTER-FORBIDDEN-KEY",
              skillMd.rel,
              `Disallowed front-matter key "${key}" (only ${Array.from(ALLOWED_FRONTMATTER_KEYS).join(", ")} allowed)`
            )
          }
        }
        if (!fm.data.name || fm.data.name !== slug) {
          addFinding(
            findings,
            "block",
            "FRONTMATTER-NAME-MISMATCH",
            skillMd.rel,
            `Front-matter name "${fm.data.name ?? ""}" must match folder slug "${slug}"`
          )
        }
        if (!fm.data.description || fm.data.description.length < 10) {
          addFinding(
            findings,
            "block",
            "FRONTMATTER-DESCRIPTION",
            skillMd.rel,
            "Front-matter description must be at least 10 characters"
          )
        }
      }
    }

    for (const file of files) {
      checkTextContent(
        file.content,
        file.rel,
        file.ext === ".md",
        file.isScript,
        findings
      )
    }
  }

  const blocked = findings.filter((f) => f.severity === "block").length
  const warnings = findings.filter((f) => f.severity === "warn").length
  return {
    ok: blocked === 0,
    skills: skillsScanned,
    findings,
    blocked,
    warnings,
  }
}

function main() {
  const args = process.argv.slice(2)
  const jsonMode = args.includes("--json")
  const allowScripts = args.includes("--allow-scripts")
  const dirFlagIdx = args.indexOf("--dir")
  const targetDir =
    dirFlagIdx >= 0 && args[dirFlagIdx + 1]
      ? path.resolve(args[dirFlagIdx + 1])
      : path.resolve(process.cwd(), "skills")

  const report = scanSkillsDirectory(targetDir, { allowScripts })

  if (jsonMode) {
    console.log(JSON.stringify(report, null, 2))
  } else if (report.findings.length === 0) {
    console.log(
      `PASS: scanned ${report.skills.length} skill(s) — 0 blocked, 0 warnings.`
    )
  } else {
    for (const f of report.findings) {
      const tag = f.severity === "block" ? "BLOCK" : "WARN"
      const extra = f.detail ? ` (${f.detail})` : ""
      console.log(`[${tag}] ${f.id} ${f.file}: ${f.title}${extra}`)
    }
    console.log(
      `\nResult: ${report.ok ? "PASS" : "FAIL"} — ${report.skills.length} skill(s), ${report.blocked} blocked, ${report.warnings} warning(s).`
    )
  }

  if (!report.ok) process.exit(1)
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)
if (isMain) main()
