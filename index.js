import { defineTool } from '@deepseek-ai/dsh-tools'
import Schema from '@deepseek-ai/schemastery'
import {
  buildMaskerConfig,
  deleteVault,
  listVaults,
  maskFile,
  maskText,
  purgeExpiredVaults,
  unmaskFile,
  unmaskText,
} from './masker.js'

export const name = 'dsh-data-masker'
export const inject = ['tools']

export const Config = Schema.object({
  dshHome: Schema.string().description('可选，显式指定 DSH_HOME 目录（留空自动读取 DSH_HOME 或 ~/.dsh）'),
  vaultDir: Schema.string().description('可选，本地脱敏映射表存放目录（默认 $DSH_HOME/storages/dsh-data-masker）'),
  vaultRetentionDays: Schema.number().default(14).description('本地映射表保留天数（超出后可通过 purge 清理）'),
  maxFileSizeBytes: Schema.number().default(10485760).description('单文件脱敏大小上限（字节，默认 10 MiB）'),
  enableEmail: Schema.boolean().default(true).description('自动脱敏邮箱地址'),
  enablePhone: Schema.boolean().default(true).description('自动脱敏手机号'),
  enableIdCard: Schema.boolean().default(true).description('自动脱敏 18 位身份证号'),
  enableIp: Schema.boolean().default(true).description('自动脱敏 IPv4 地址'),
  enableSecrets: Schema.boolean().default(true).description('自动脱敏常见 API Key / Token'),
  defaultEntities: Schema.array(Schema.string())
    .default([])
    .description('常驻脱敏的自定义业务实体词表（如公司名、客户名、内部域名）'),
})

function fmtCategories(byCategory) {
  const entries = Object.entries(byCategory || {})
  return entries.length > 0 ? entries.map(([k, v]) => `${k}:${v}`).join(', ') : '无'
}

export function apply(ctx, rawConfig = {}) {
  const config = buildMaskerConfig(rawConfig)
  const log = ctx.logger?.(name) ?? console

  // 1. 文本脱敏
  ctx.tools.register(
    defineTool({
      name: 'mask_text',
      description:
        '对输入文本做一致性可逆假名脱敏（邮箱、手机号、身份证、IP、密钥及自定义实体词表），相同值在同一 vaultId 下映射为相同假名，便于安全分析后用 unmask_text 还原。',
      parameters: {
        text: {
          type: 'string',
          description: '必填，需要脱敏的原始文本。',
        },
        vaultId: {
          type: 'string',
          description: '可选，映射库标识（如 "erp-audit-01"）；同一任务复用相同 vaultId 可保持跨段一致性。',
        },
        entities: {
          type: 'array',
          items: { type: 'string' },
          description: '可选，本次额外需要假名化的业务词表（客户名、公司名、单号等，最长优先匹配）。',
        },
      },
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: value }],
      },
      async execute(args) {
        if (typeof args?.text !== 'string') throw new Error('必须提供 text 字符串')
        const res = await maskText(args.text, config, {
          vaultId: args.vaultId,
          entities: args.entities,
        })
        return [
          `### 脱敏结果（\`vaultId: ${res.vaultId}\`）`,
          `- **替换次数**：${res.totalReplacements} 次（新增映射 ${res.newMappings} 条，库内共 ${res.totalUniqueEntities} 个实体，分布：${fmtCategories(res.byCategory)}）`,
          '',
          '```text',
          res.maskedText,
          '```',
        ].join('\n')
      },
    }),
  )

  // 2. 文件级脱敏（避免原文件明文直接进入上下文）
  ctx.tools.register(
    defineTool({
      name: 'mask_file',
      description:
        '在本地直接对 CSV/JSON/XML/日志/Markdown 文件执行一致性可逆脱敏并写入新文件，原文件明文不会进入对话上下文；之后直接读取脱敏后的文件即可安全分析。',
      parameters: {
        inputPath: {
          type: 'string',
          description: '必填，待脱敏的本地文件绝对路径。',
        },
        outputPath: {
          type: 'string',
          description: '可选，输出文件路径；留空默认生成同目录下的 `<文件名>.masked.<扩展名>`。',
        },
        vaultId: {
          type: 'string',
          description: '可选，映射库 ID；多份关联报表使用相同 vaultId 可保持主键/实体映射一致。',
        },
        entities: {
          type: 'array',
          items: { type: 'string' },
          description: '可选，需要假名化的自定义业务词表（客户名、供应商名、项目代号等）。',
        },
      },
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: value }],
      },
      async execute(args) {
        if (!args?.inputPath) throw new Error('必须提供 inputPath')
        const res = await maskFile(args.inputPath, config, {
          outputPath: args.outputPath,
          vaultId: args.vaultId,
          entities: args.entities,
        })
        return [
          `### 文件脱敏完成（\`vaultId: ${res.vaultId}\`）`,
          `- **源文件**：\`${res.inputPath}\``,
          `- **脱敏输出**：\`${res.outputPath}\`（可直接读取此文件进行分析）`,
          `- **替换统计**：共 ${res.totalReplacements} 处（新增 ${res.newMappings} 条，库内共 ${res.totalUniqueEntities} 个实体；分类：${fmtCategories(res.byCategory)}）`,
        ].join('\n')
      },
    }),
  )

  // 3. 文本或文件一键还原
  ctx.tools.register(
    defineTool({
      name: 'unmask_text',
      description:
        '使用本地指定 vaultId 映射库，将分析报告、SQL 或文件中的假名（如 [[ENT_001]]、[[EMAIL_001]]）无损还原回真实业务名称。支持文本直出或文件到文件还原。',
      parameters: {
        vaultId: {
          type: 'string',
          description: '必填，脱敏时使用的 vaultId。',
        },
        text: {
          type: 'string',
          description: '可选（与 inputPath 二选一），需要还原的文本内容。',
        },
        inputPath: {
          type: 'string',
          description: '可选（与 text 二选一），需要还原的本地文件路径。',
        },
        outputPath: {
          type: 'string',
          description: '可选，文件还原模式下的输出路径（留空默认 `<文件名>.unmasked.<扩展名>`）。',
        },
      },
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: value }],
      },
      async execute(args) {
        if (!args?.vaultId) throw new Error('必须提供 vaultId')
        if (args.inputPath) {
          const res = await unmaskFile(args.inputPath, args.vaultId, config, { outputPath: args.outputPath })
          return [
            `### 文件还原完成（\`vaultId: ${res.vaultId}\`）`,
            `- **输入文件**：\`${res.inputPath}\``,
            `- **还原输出**：\`${res.outputPath}\``,
            `- **还原假名数**：${res.restoredCount} 处`,
          ].join('\n')
        }
        if (typeof args.text !== 'string') throw new Error('必须提供 text 或 inputPath')
        const res = await unmaskText(args.text, args.vaultId, config)
        return [
          `### 还原结果（\`vaultId: ${res.vaultId}\`，共还原 ${res.restoredCount} 处）`,
          '',
          res.unmaskedText,
        ].join('\n')
      },
    }),
  )

  // 4. 映射库管理（列表 / 删除 / 清理过期）
  ctx.tools.register(
    defineTool({
      name: 'mask_vault_manage',
      description: '管理本地脱敏映射库：列出所有 vault（仅显示实体数量与更新时间，不暴露明文）、销毁指定 vault 或清理过期 vault。',
      parameters: {
        action: {
          type: 'string',
          description: '操作类型："list"（默认）、"delete"（需传 vaultId）或 "purge"（清理过期映射库）。',
        },
        vaultId: {
          type: 'string',
          description: '当 action 为 "delete" 时必填。',
        },
      },
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: value }],
      },
      async execute(args) {
        const action = String(args?.action || 'list').trim()
        if (action === 'delete') {
          if (!args?.vaultId) throw new Error('delete 操作必须提供 vaultId')
          const res = await deleteVault(args.vaultId, config)
          return `已彻底销毁本地脱敏映射库 \`${res.vaultId}\`。`
        }
        if (action === 'purge') {
          const removed = await purgeExpiredVaults(config)
          return removed.length > 0
            ? `已清理 ${removed.length} 个过期映射库：${removed.map((id) => `\`${id}\``).join(', ')}`
            : '当前没有已过期的映射库。'
        }

        const snap = await listVaults(config)
        const lines = [
          `### 本地脱敏映射库列表（共 ${snap.items.length} 个）`,
          `- **目录**：\`${snap.vaultDir}\`（文件权限 0600，保留 ${snap.retentionDays} 天）`,
        ]
        if (snap.items.length === 0) {
          lines.push('', '当前暂无本地映射库。')
          return lines.join('\n')
        }
        lines.push(
          '',
          '| Vault ID | 实体数 | 分类计数 | 更新时间 | 状态 |',
          '| --- | --- | --- | --- | --- |',
          ...snap.items.map((v) => {
            const dt = new Date(v.updatedAt).toISOString().replace('T', ' ').slice(0, 16)
            return `| \`${v.vaultId}\` | ${v.entityCount} | ${fmtCategories(v.counters)} | ${dt} | ${v.expired ? '已过期' : '有效'} |`
          }),
        )
        return lines.join('\n')
      },
    }),
  )

  log.info(`[${name}] loaded (vaultDir=${config.vaultDir})`)
}
