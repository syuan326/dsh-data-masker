import fs from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'

const DAY_MS = 86_400_000

const BUILTIN_RULES = [
  {
    key: 'enableSecrets',
    label: 'SECRET',
    regex: /\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{12,}|AKIA[0-9A-Z]{16})\b/g,
  },
  {
    key: 'enableEmail',
    label: 'EMAIL',
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
  {
    key: 'enableIdCard',
    label: 'IDCARD',
    regex: /(?<![0-9A-Za-z])[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?![0-9A-Za-z])/g,
  },
  {
    key: 'enablePhone',
    label: 'PHONE',
    regex: /(?<!\d)(?:\+?86[-\s]?)?1[3-9]\d{9}(?!\d)/g,
  },
  {
    key: 'enableIp',
    label: 'IP',
    regex: /(?<!\d)(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d)/g,
  },
]

export function resolveDshHome(config = {}) {
  return path.resolve(config?.dshHome || process.env.DSH_HOME || path.join(os.homedir(), '.dsh'))
}

export function buildMaskerConfig(raw = {}) {
  const dshHome = resolveDshHome(raw)
  return {
    dshHome,
    vaultDir: raw.vaultDir
      ? path.resolve(raw.vaultDir)
      : path.join(dshHome, 'storages', 'dsh-data-masker'),
    vaultRetentionDays: Math.max(1, Math.min(365, Number(raw.vaultRetentionDays) || 14)),
    maxFileSizeBytes: Math.max(64 * 1024, Number(raw.maxFileSizeBytes) || 10 * 1024 * 1024),
    rules: {
      enableEmail: raw.enableEmail !== false,
      enablePhone: raw.enablePhone !== false,
      enableIdCard: raw.enableIdCard !== false,
      enableIp: raw.enableIp !== false,
      enableSecrets: raw.enableSecrets !== false,
    },
    defaultEntities: Array.isArray(raw.defaultEntities)
      ? [...new Set(raw.defaultEntities.map((x) => String(x || '').trim()).filter(Boolean))]
      : [],
  }
}

export function assertSafeVaultId(vaultId) {
  const clean = String(vaultId || '').trim()
  if (!clean || !/^[A-Za-z0-9._-]{1,64}$/.test(clean) || clean === '.' || clean === '..') {
    throw new Error(`非法的 vaultId：${vaultId}（仅允许字母、数字、点、下划线和短横线）`)
  }
  return clean
}

function vaultFilePath(vaultId, config) {
  const safeId = assertSafeVaultId(vaultId)
  const root = path.resolve(config.vaultDir)
  const full = path.resolve(root, `${safeId}.json`)
  if (path.dirname(full) !== root) {
    throw new Error(`非法 vault 路径：${vaultId}`)
  }
  return { safeId, full }
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

async function loadVault(vaultId, config, createIfMissing = true) {
  const { safeId, full } = vaultFilePath(vaultId, config)
  try {
    const raw = await fs.readFile(full, 'utf8')
    const parsed = JSON.parse(raw)
    if (parsed && typeof parsed === 'object' && parsed.forward && parsed.reverse) {
      return { safeId, full, vault: parsed }
    }
  } catch {
    if (!createIfMissing) {
      throw new Error(`未找到本地脱敏映射表 vaultId=${safeId}`)
    }
  }

  const now = Date.now()
  return {
    safeId,
    full,
    vault: {
      version: 1,
      vaultId: safeId,
      createdAt: now,
      updatedAt: now,
      counters: {},
      forward: {}, // rawValue -> token
      reverse: {}, // token -> rawValue
    },
  }
}

async function saveVault(fullPath, vault) {
  vault.updatedAt = Date.now()
  await fs.mkdir(path.dirname(fullPath), { recursive: true, mode: 0o700 })
  const tmp = `${fullPath}.${process.pid}.tmp`
  await fs.writeFile(tmp, JSON.stringify(vault, null, 2), { encoding: 'utf8', mode: 0o600 })
  await fs.rename(tmp, fullPath)
  await fs.chmod(fullPath, 0o600).catch(() => {})
}

function getOrCreateToken(vault, label, rawValue) {
  if (Object.hasOwn(vault.forward, rawValue)) {
    return { token: vault.forward[rawValue], isNew: false }
  }
  const cleanLabel = String(label || 'ENT')
    .toUpperCase()
    .replace(/[^A-Z0-9_]/g, '_')
    .slice(0, 16) || 'ENT'
  const nextNum = (Number(vault.counters[cleanLabel]) || 0) + 1
  vault.counters[cleanLabel] = nextNum
  const token = `[[${cleanLabel}_${String(nextNum).padStart(3, '0')}]]`
  vault.forward[rawValue] = token
  vault.reverse[token] = rawValue
  return { token, isNew: true }
}

function isAlreadyToken(str) {
  return /^\[\[[A-Z0-9_]+_\d{3,}\]\]$/.test(str)
}

export async function maskText(text, config, opts = {}) {
  const input = String(text ?? '')
  const vaultId = opts.vaultId ? assertSafeVaultId(opts.vaultId) : `v_${new Date().toISOString().slice(0, 10).replace(/-/g, '')}`
  const { safeId, full, vault } = await loadVault(vaultId, config, true)

  const stats = {
    totalReplacements: 0,
    newMappings: 0,
    byCategory: {},
  }

  const applyReplacement = (raw, label) => {
    if (!raw || isAlreadyToken(raw)) return raw
    const { token, isNew } = getOrCreateToken(vault, label, raw)
    stats.totalReplacements += 1
    if (isNew) stats.newMappings += 1
    stats.byCategory[label] = (stats.byCategory[label] || 0) + 1
    return token
  }

  let output = input

  // 1. 自定义实体词表（按长度降序，避免短词误切长词）
  const mergedEntities = [
    ...new Set([
      ...config.defaultEntities,
      ...(Array.isArray(opts.entities) ? opts.entities.map((x) => String(x || '').trim()).filter(Boolean) : []),
    ]),
  ].sort((a, b) => b.length - a.length)

  if (mergedEntities.length > 0) {
    const entityRe = new RegExp(mergedEntities.map(escapeRegExp).join('|'), 'g')
    output = output.replace(entityRe, (match) => applyReplacement(match, 'ENT'))
  }

  // 2. 自定义正则规则
  if (Array.isArray(opts.customPatterns)) {
    for (const rule of opts.customPatterns) {
      if (!rule || typeof rule.pattern !== 'string' || !rule.pattern.trim()) continue
      const label = String(rule.label || 'CUSTOM').toUpperCase().replace(/[^A-Z0-9_]/g, '_') || 'CUSTOM'
      const flags = typeof rule.flags === 'string' && rule.flags.includes('g') ? rule.flags : `${rule.flags || ''}g`
      const re = new RegExp(rule.pattern, flags)
      output = output.replace(re, (match) => applyReplacement(match, label))
    }
  }

  // 3. 内置常见敏感字段规则
  const activeRules = { ...config.rules, ...(opts.rules || {}) }
  for (const rule of BUILTIN_RULES) {
    if (!activeRules[rule.key]) continue
    const re = new RegExp(rule.regex.source, rule.regex.flags)
    output = output.replace(re, (match) => applyReplacement(match, rule.label))
  }

  if (stats.newMappings > 0 || opts.alwaysSave) {
    await saveVault(full, vault)
  }

  return {
    vaultId: safeId,
    vaultPath: full,
    maskedText: output,
    totalUniqueEntities: Object.keys(vault.forward).length,
    ...stats,
  }
}

export async function unmaskText(text, vaultId, config) {
  const input = String(text ?? '')
  const { safeId, vault } = await loadVault(vaultId, config, false)
  const tokens = Object.keys(vault.reverse).sort((a, b) => b.length - a.length)
  if (tokens.length === 0) {
    return { vaultId: safeId, unmaskedText: input, restoredCount: 0 }
  }

  let restoredCount = 0
  const re = new RegExp(tokens.map(escapeRegExp).join('|'), 'g')
  const output = input.replace(re, (match) => {
    if (Object.hasOwn(vault.reverse, match)) {
      restoredCount += 1
      return vault.reverse[match]
    }
    return match
  })

  return {
    vaultId: safeId,
    unmaskedText: output,
    restoredCount,
  }
}

function defaultDerivedPath(inputPath, suffix) {
  const parsed = path.parse(path.resolve(inputPath))
  return path.join(parsed.dir, `${parsed.name}.${suffix}${parsed.ext || '.txt'}`)
}

export async function maskFile(inputPath, config, opts = {}) {
  const src = path.resolve(String(inputPath || ''))
  const stat = await fs.stat(src)
  if (!stat.isFile()) throw new Error(`目标不是普通文件：${src}`)
  if (stat.size > config.maxFileSizeBytes) {
    throw new Error(`文件体积 ${(stat.size / 1048576).toFixed(2)} MiB 超过上限 ${(config.maxFileSizeBytes / 1048576).toFixed(2)} MiB`)
  }

  const rawText = await fs.readFile(src, 'utf8')
  const res = await maskText(rawText, config, { ...opts, alwaysSave: true })
  const outPath = opts.outputPath ? path.resolve(opts.outputPath) : defaultDerivedPath(src, 'masked')
  await fs.mkdir(path.dirname(outPath), { recursive: true })
  await fs.writeFile(outPath, res.maskedText, 'utf8')

  return {
    vaultId: res.vaultId,
    inputPath: src,
    outputPath: outPath,
    bytesIn: Buffer.byteLength(rawText, 'utf8'),
    bytesOut: Buffer.byteLength(res.maskedText, 'utf8'),
    totalReplacements: res.totalReplacements,
    newMappings: res.newMappings,
    totalUniqueEntities: res.totalUniqueEntities,
    byCategory: res.byCategory,
  }
}

export async function unmaskFile(inputPath, vaultId, config, opts = {}) {
  const src = path.resolve(String(inputPath || ''))
  const rawText = await fs.readFile(src, 'utf8')
  const res = await unmaskText(rawText, vaultId, config)
  const outPath = opts.outputPath ? path.resolve(opts.outputPath) : defaultDerivedPath(src, 'unmasked')
  await fs.mkdir(path.dirname(outPath), { recursive: true })
  await fs.writeFile(outPath, res.unmaskedText, 'utf8')

  return {
    vaultId: res.vaultId,
    inputPath: src,
    outputPath: outPath,
    restoredCount: res.restoredCount,
  }
}

export async function listVaults(config) {
  const dir = path.resolve(config.vaultDir)
  const files = await fs.readdir(dir).catch(() => [])
  const expireMs = config.vaultRetentionDays * DAY_MS
  const now = Date.now()
  const items = []

  for (const file of files) {
    if (!file.endsWith('.json')) continue
    const full = path.join(dir, file)
    const stat = await fs.stat(full).catch(() => null)
    if (!stat || !stat.isFile()) continue
    try {
      const parsed = JSON.parse(await fs.readFile(full, 'utf8'))
      const updatedAt = Number(parsed.updatedAt || stat.mtimeMs)
      items.push({
        vaultId: String(parsed.vaultId || file.slice(0, -5)),
        entityCount: Object.keys(parsed.forward || {}).length,
        counters: parsed.counters || {},
        updatedAt,
        sizeBytes: stat.size,
        expired: now - updatedAt > expireMs,
      })
    } catch {
      // ignore corrupt json
    }
  }

  items.sort((a, b) => b.updatedAt - a.updatedAt)
  return { vaultDir: dir, retentionDays: config.vaultRetentionDays, items }
}

export async function deleteVault(vaultId, config) {
  const { safeId, full } = vaultFilePath(vaultId, config)
  await fs.rm(full, { force: true })
  return { vaultId: safeId }
}

export async function purgeExpiredVaults(config) {
  const { items } = await listVaults(config)
  const removed = []
  for (const item of items) {
    if (item.expired) {
      await deleteVault(item.vaultId, config)
      removed.push(item.vaultId)
    }
  }
  return removed
}
