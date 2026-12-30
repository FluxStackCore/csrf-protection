/** O pacote como quem instala o recebe: tipos gerados, em qualquer moduleResolution. `bun run test` monta `dist/` antes. */
import { afterAll, describe, expect, test } from 'bun:test'
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import ts from 'typescript'
import pkg from '../package.json'

const root = join(import.meta.dir, '..')
// Dentro do pacote, para o nome dele resolver pelos `exports`.
const dir = mkdtempSync(join(import.meta.dir, 'pacote-'))
afterAll(() => rmSync(dir, { recursive: true, force: true }))

describe('pacote publicado', () => {
  test.each(Object.entries(pkg.exports))('%s: tipos gerados e arquivos no lugar', (_name, target) => {
    expect(target.types).toMatch(/^\.\/dist\/.+\.d\.ts$/)
    for (const file of Object.values(target)) expect(existsSync(join(root, file))).toBe(true)
  })

  test.each([
    ['bundler', ts.ModuleKind.ESNext, ts.ModuleResolutionKind.Bundler],
    ['nodenext', ts.ModuleKind.NodeNext, ts.ModuleResolutionKind.NodeNext],
  ])('tsc com moduleResolution %s', (name, module, moduleResolution) => {
    const file = join(dir, `${name}.ts`)
    writeFileSync(
      file,
      `import { csrfProtectionPlugin } from '@fluxstack/plugin-csrf-protection'
import { getHeaders } from '@fluxstack/plugin-csrf-protection/client'
import { CsrfService } from '@fluxstack/plugin-csrf-protection/server'
import { csrfConfig } from '@fluxstack/plugin-csrf-protection/config'
const token: string = new CsrfService({ tokenLength: 32 }).generateToken()
const enabled: boolean = csrfConfig.enabled
// @ts-expect-error os tipos chegam: não viraram any
const wrong: number = csrfProtectionPlugin.name
export { getHeaders, token, enabled, wrong }
`,
    )
    const options = { strict: true, noEmit: true, skipLibCheck: true, target: ts.ScriptTarget.ES2022, module, moduleResolution, types: ['node'] }
    const errors = ts.getPreEmitDiagnostics(ts.createProgram([file], options))
    expect(errors.map((error) => ts.flattenDiagnosticMessageText(error.messageText, '\n'))).toEqual([])
  }, 60_000)
})
