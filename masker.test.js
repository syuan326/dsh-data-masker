import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import {
  buildMaskerConfig,
  deleteVault,
  listVaults,
  maskFile,
  maskText,
  unmaskFile,
  unmaskText,
} from './masker.js'

test('dsh-data-masker: deterministic pseudonymization, longest-first entities, and lossless file round-trip', async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'dsh-masker-test-'))
  const config = buildMaskerConfig({
    dshHome: root,
    defaultEntities: ['华南精密制造有限公司', '华南精密'],
  })

  const sample = [
    '客户：华南精密制造有限公司（简称华南精密）',
    '联系人邮箱：ops@client-example.com，手机：13812345678，服务器：10.20.30.40',
    '复查：华南精密制造有限公司 的邮箱仍是 ops@client-example.com，密钥 sk-abc1234567890abcdef',
  ].join('\n')

  const masked = await maskText(sample, config, { vaultId: 'audit-01' })
  assert.doesNotMatch(masked.maskedText, /华南精密/)
  assert.doesNotMatch(masked.maskedText, /ops@client-example\.com/)
  assert.doesNotMatch(masked.maskedText, /13812345678/)
  assert.doesNotMatch(masked.maskedText, /10\.20\.30\.40/)
  assert.doesNotMatch(masked.maskedText, /sk-abc1234567890abcdef/)

  // 验证同一实体前后映射完全一致
  const matches = masked.maskedText.match(/\[\[EMAIL_001\]\]/g) || []
  assert.equal(matches.length, 2)
  const ent1Matches = masked.maskedText.match(/\[\[ENT_001\]\]/g) || []
  assert.equal(ent1Matches.length, 2)

  // 无损还原
  const restored = await unmaskText(masked.maskedText, 'audit-01', config)
  assert.equal(restored.unmaskedText, sample)
  assert.ok(restored.restoredCount >= 6)

  // 文件级脱敏与还原
  const csvPath = path.join(root, 'ledger.csv')
  await fs.writeFile(csvPath, `company,email,amount\n华南精密制造有限公司,ops@client-example.com,9800.50\n`, 'utf8')
  const fMask = await maskFile(csvPath, config, { vaultId: 'audit-01' })
  const maskedCsv = await fs.readFile(fMask.outputPath, 'utf8')
  assert.match(maskedCsv, /\[\[ENT_001\]\],\[\[EMAIL_001\]\],9800\.50/)

  const fUnmask = await unmaskFile(fMask.outputPath, 'audit-01', config)
  assert.equal(await fs.readFile(fUnmask.outputPath, 'utf8'), await fs.readFile(csvPath, 'utf8'))

  // Vault 管理
  const list = await listVaults(config)
  assert.equal(list.items.length, 1)
  assert.equal(list.items[0].vaultId, 'audit-01')

  await deleteVault('audit-01', config)
  const afterDel = await listVaults(config)
  assert.equal(afterDel.items.length, 0)

  await fs.rm(root, { recursive: true, force: true })
})
