/**
 * Testes do endurecimento do plugin CSRF (v1.3.0):
 * - fetch patch só injeta header em requests same-origin
 * - config interpolada no JS gerado com escape (JSON.stringify)
 * - parse de cookie robusto
 * - exclusão de paths por segmento (não por prefixo cru)
 * - /api/__csrf valida o formato do cookie existente
 * - modo assinado (HMAC) opt-in
 * - versão do plugin lida do package.json
 */

import { describe, test, expect, beforeAll } from 'vitest'
import { createHmac } from 'crypto'
import pkg from '../package.json'
import { parseCookie } from '../shared/cookie'
import { isExcludedPath, buildClientHookCode, resolveSigningSecret } from '../server/helpers'
import { CsrfService } from '../server/CsrfService'
import { csrfProtectionPlugin } from '../index'

// ---------------------------------------------------------------------------
// Helpers de teste
// ---------------------------------------------------------------------------

interface FetchCall { input: unknown; init: RequestInit | undefined }

/** Executa o hook gerado num "browser" falso e devolve o fetch patchado + chamadas. */
async function runHook(code: string, cookie = 'XSRF-TOKEN=tok123') {
  const calls: FetchCall[] = []
  const location = { href: 'https://app.example.com/page', origin: 'https://app.example.com' }
  const window: any = {
    location,
    fetch: (input: unknown, init?: RequestInit) => {
      calls.push({ input, init })
      return Promise.resolve(new Response('{}'))
    },
  }
  const document = { cookie, querySelector: () => null }
  new Function('window', 'document', 'location', code)(window, document, location)
  await new Promise(r => setTimeout(r, 0))
  return { fetch: window.fetch as typeof fetch, calls }
}

function headerOf(call: FetchCall, name: string): string | null {
  const h = call.init?.headers
  if (!h) return null
  return new Headers(h as HeadersInit).get(name)
}

// ---------------------------------------------------------------------------
// 3. Parse de cookie
// ---------------------------------------------------------------------------

describe('parseCookie', () => {
  test('aceita separador sem espaço', () => {
    expect(parseCookie('a=1;XSRF-TOKEN=abc', 'XSRF-TOKEN')).toBe('abc')
  })
  test('tolera espaços extras', () => {
    expect(parseCookie('a=1 ;   XSRF-TOKEN=abc  ', 'XSRF-TOKEN')).toBe('abc')
  })
  test('não confunde nome com sufixo de outro cookie', () => {
    expect(parseCookie('XXSRF-TOKEN=bad; XSRF-TOKEN=good', 'XSRF-TOKEN')).toBe('good')
  })
  test('decodifica valores percent-encoded', () => {
    expect(parseCookie('XSRF-TOKEN=a%2Eb', 'XSRF-TOKEN')).toBe('a.b')
  })
  test('decode inválido não lança — devolve valor cru', () => {
    expect(parseCookie('XSRF-TOKEN=%E0%A4%A', 'XSRF-TOKEN')).toBe('%E0%A4%A')
  })
  test('undefined quando ausente', () => {
    expect(parseCookie(undefined, 'X')).toBeUndefined()
    expect(parseCookie('a=1', 'X')).toBeUndefined()
  })
})

// ---------------------------------------------------------------------------
// 4. Exclusão de paths
// ---------------------------------------------------------------------------

describe('isExcludedPath', () => {
  const excludes = ['/swagger', '/api/health']
  test('match exato', () => {
    expect(isExcludedPath('/swagger', excludes)).toBe(true)
  })
  test('sub-path após "/"', () => {
    expect(isExcludedPath('/swagger/json', excludes)).toBe(true)
  })
  test('prefixo sem "/" NÃO é excluído', () => {
    expect(isExcludedPath('/swaggerX', excludes)).toBe(false)
    expect(isExcludedPath('/api/healthcheck-admin', excludes)).toBe(false)
  })
  test('exclusão configurada com barra final', () => {
    expect(isExcludedPath('/docs/a', ['/docs/'])).toBe(true)
    expect(isExcludedPath('/docsX', ['/docs/'])).toBe(false)
  })
})

// ---------------------------------------------------------------------------
// 1 + 2. Client hook gerado
// ---------------------------------------------------------------------------

describe('buildClientHookCode — escape da config', () => {
  test('valores maliciosos não quebram nem executam código', () => {
    ;(globalThis as any).__pwned = false
    const evil = "x';globalThis.__pwned=true;//"
    const code = buildClientHookCode(evil, 'x-csrf-token')
    expect(() => new Function('window', 'document', 'location', code)).not.toThrow()
    expect(code).toContain(JSON.stringify(evil))
    expect((globalThis as any).__pwned).toBe(false)
  })
  test('"</script>" é escapado', () => {
    const code = buildClientHookCode('a</script><script>alert(1)</script>', 'h')
    expect(code).not.toContain('</script>')
  })
})

describe('buildClientHookCode — fetch patch só same-origin', () => {
  const code = buildClientHookCode('XSRF-TOKEN', 'x-csrf-token')

  test('POST relativo (same-origin) recebe o header', async () => {
    const { fetch, calls } = await runHook(code)
    await fetch('/api/users', { method: 'POST' })
    expect(headerOf(calls.at(-1)!, 'x-csrf-token')).toBe('tok123')
  })

  test('POST absoluto same-origin recebe o header', async () => {
    const { fetch, calls } = await runHook(code)
    await fetch('https://app.example.com/api/x', { method: 'POST' })
    expect(headerOf(calls.at(-1)!, 'x-csrf-token')).toBe('tok123')
  })

  test('POST cross-origin (string) NÃO recebe o header', async () => {
    const { fetch, calls } = await runHook(code)
    await fetch('https://evil.example.net/steal', { method: 'POST' })
    expect(headerOf(calls.at(-1)!, 'x-csrf-token')).toBeNull()
  })

  test('POST cross-origin (URL) NÃO recebe o header', async () => {
    const { fetch, calls } = await runHook(code)
    await fetch(new URL('https://evil.example.net/steal'), { method: 'POST' })
    expect(headerOf(calls.at(-1)!, 'x-csrf-token')).toBeNull()
  })

  test('Request cross-origin NÃO recebe o header', async () => {
    const { fetch, calls } = await runHook(code)
    await fetch(new Request('https://evil.example.net/steal', { method: 'POST' }))
    expect(headerOf(calls.at(-1)!, 'x-csrf-token')).toBeNull()
  })

  test('Request same-origin (método no Request) recebe o header e preserva os existentes', async () => {
    const { fetch, calls } = await runHook(code)
    const req = new Request('https://app.example.com/api/x', {
      method: 'DELETE',
      headers: { 'x-custom': '1' },
    })
    await fetch(req)
    const last = calls.at(-1)!
    expect(headerOf(last, 'x-csrf-token')).toBe('tok123')
    expect(headerOf(last, 'x-custom')).toBe('1')
  })

  test('GET não recebe o header', async () => {
    const { fetch, calls } = await runHook(code)
    await fetch('/api/users')
    expect(headerOf(calls.at(-1)!, 'x-csrf-token')).toBeNull()
  })

  test('cookie sem espaço após ";" ainda é lido pelo client', async () => {
    const { fetch, calls } = await runHook(code, 'a=1;XSRF-TOKEN=tok123')
    await fetch('/api/users', { method: 'POST' })
    expect(headerOf(calls.at(-1)!, 'x-csrf-token')).toBe('tok123')
  })
})

// ---------------------------------------------------------------------------
// 5 + 6. CsrfService (formato + HMAC)
// ---------------------------------------------------------------------------

describe('CsrfService — modo não assinado (default)', () => {
  const svc = new CsrfService({ tokenLength: 32 })
  test('gera hex de 64 chars e reconhece o formato', () => {
    const tok = svc.generateToken()
    expect(tok).toMatch(/^[0-9a-f]{64}$/)
    expect(svc.isValidFormat(tok)).toBe(true)
  })
  test('rejeita formatos inválidos', () => {
    expect(svc.isValidFormat('evil')).toBe(false)
    expect(svc.isValidFormat('z'.repeat(64))).toBe(false)
    expect(svc.isValidFormat(undefined)).toBe(false)
  })
  test('validateToken mantém comportamento (igualdade timing-safe)', () => {
    const tok = svc.generateToken()
    expect(svc.validateToken(tok, tok)).toBe(true)
    expect(svc.validateToken(tok, svc.generateToken())).toBe(false)
  })
})

describe('CsrfService — modo assinado (HMAC, opt-in)', () => {
  const secret = 's3cret-for-tests'
  const svc = new CsrfService({ tokenLength: 32, secret })

  test('token = random.hmac(random)', () => {
    const tok = svc.generateToken()
    const [rnd, mac] = tok.split('.')
    expect(rnd).toMatch(/^[0-9a-f]{64}$/)
    expect(mac).toBe(createHmac('sha256', secret).update(rnd!).digest('hex'))
    expect(svc.isValidFormat(tok)).toBe(true)
  })

  test('par cookie/header válido é aceito', () => {
    const tok = svc.generateToken()
    expect(svc.validateToken(tok, tok)).toBe(true)
  })

  test('token forjado pelo atacante (mesmo valor em cookie e header) é rejeitado', () => {
    const forged = 'a'.repeat(64) + '.' + 'b'.repeat(64)
    expect(svc.validateToken(forged, forged)).toBe(false)
    expect(svc.isValidFormat(forged)).toBe(false)
  })

  test('token não assinado é rejeitado em modo assinado', () => {
    const plain = new CsrfService({ tokenLength: 32 }).generateToken()
    expect(svc.validateToken(plain, plain)).toBe(false)
  })

  test('token assinado com outro secret é rejeitado', () => {
    const other = new CsrfService({ tokenLength: 32, secret: 'outro' }).generateToken()
    expect(svc.validateToken(other, other)).toBe(false)
  })

  test('header diferente do cookie é rejeitado', () => {
    expect(svc.validateToken(svc.generateToken(), svc.generateToken())).toBe(false)
  })
})

describe('resolveSigningSecret', () => {
  const mkLogger = () => {
    const warns: string[] = []
    return { warns, logger: { warn: (m: string) => { warns.push(m) } } }
  }

  test('signed=false → sem secret', () => {
    const { logger } = mkLogger()
    expect(resolveSigningSecret({ signed: false, secret: 'x', isProduction: true, logger })).toBeUndefined()
  })
  test('signed=true com secret → usa o secret', () => {
    const { logger } = mkLogger()
    expect(resolveSigningSecret({ signed: true, secret: 'abc', isProduction: true, logger })).toBe('abc')
  })
  test('signed=true sem secret em dev → secret efêmero + aviso', () => {
    const { logger, warns } = mkLogger()
    const s = resolveSigningSecret({ signed: true, secret: '', isProduction: false, logger })
    expect(s).toMatch(/^[0-9a-f]{64}$/)
    expect(warns.length).toBe(1)
  })
  test('signed=true sem secret em produção → erro claro', () => {
    const { logger } = mkLogger()
    expect(() => resolveSigningSecret({ signed: true, secret: '', isProduction: true, logger }))
      .toThrow(/CSRF_SECRET/)
  })
})

// ---------------------------------------------------------------------------
// Integração com o plugin (endpoint + validação + versão)
// ---------------------------------------------------------------------------

describe('plugin csrf-protection', () => {
  const hooks: Record<string, string> = {}

  beforeAll(async () => {
    const logger = { info() {}, warn() {}, error() {}, debug() {} }
    await csrfProtectionPlugin.setup!({
      config: {},
      logger,
      app: {},
      utils: {},
      clientHooks: { register: (name: string, code: string) => { hooks[name] = code } },
    } as any)
  })

  test('version vem do package.json', () => {
    expect(csrfProtectionPlugin.version).toBe(pkg.version)
  })

  test('hook registrado usa o gerador com escape', () => {
    expect(hooks.onEdenInit).toBe(buildClientHookCode('XSRF-TOKEN', 'x-csrf-token'))
  })

  const app = () => (csrfProtectionPlugin as any).plugin as { handle(r: Request): Promise<Response> }

  test('/api/__csrf devolve cookie existente se o formato for válido', async () => {
    const valid = 'ab'.repeat(32)
    const res = await app().handle(new Request('http://localhost/api/__csrf', {
      headers: { cookie: `XSRF-TOKEN=${valid}` },
    }))
    expect((await res.json()).token).toBe(valid)
  })

  test('/api/__csrf troca cookie com formato inválido por um novo', async () => {
    const res = await app().handle(new Request('http://localhost/api/__csrf', {
      headers: { cookie: 'XSRF-TOKEN=attacker-chosen' },
    }))
    const { token } = await res.json()
    expect(token).not.toBe('attacker-chosen')
    expect(token).toMatch(/^[0-9a-f]{64}$/)
    expect(res.headers.get('set-cookie') ?? '').toContain(`XSRF-TOKEN=${token}`)
  })

  const validate = async (path: string, headers: Record<string, string> = {}) => {
    const ctx: any = {
      request: new Request('http://localhost' + path, { method: 'POST' }),
      path,
      method: 'POST',
      headers,
      query: {},
      params: {},
      errors: [],
      isValid: true,
    }
    await csrfProtectionPlugin.onRequestValidation!(ctx)
    return ctx
  }

  test('"/swaggerX" não é liberado pela exclusão de "/swagger"', async () => {
    expect((await validate('/swaggerX')).isValid).toBe(false)
  })

  test('"/swagger/json" continua excluído', async () => {
    expect((await validate('/swagger/json')).isValid).toBe(true)
  })

  // O axios lê o cookie XSRF-TOKEN e manda X-XSRF-TOKEN sem configuração nenhuma.
  test('aceita o header X-XSRF-TOKEN, que o axios manda sozinho', async () => {
    const tok = 'ef'.repeat(32)
    const ctx = await validate('/api/users', { cookie: `XSRF-TOKEN=${tok}`, 'x-xsrf-token': tok })
    expect(ctx.errors).toEqual([])
    expect(ctx.isValid).toBe(true)
  })

  test('X-XSRF-TOKEN diferente do cookie continua recusado', async () => {
    const ctx = await validate('/api/users', { cookie: `XSRF-TOKEN=${'ef'.repeat(32)}`, 'x-xsrf-token': 'ab'.repeat(32) })
    expect(ctx.errors.map((e: { code: string }) => e.code)).toEqual(['CSRF_TOKEN_INVALID'])
  })

  test('pedido de outro site (cookie sem header) continua recusado', async () => {
    const ctx = await validate('/api/users', { cookie: `XSRF-TOKEN=${'ef'.repeat(32)}` })
    expect(ctx.errors.map((e: { code: string }) => e.code)).toEqual(['CSRF_TOKEN_MISSING'])
  })

  test('com os dois headers, vale o configurado', async () => {
    const tok = 'ef'.repeat(32)
    const ctx = await validate('/api/users', { cookie: `XSRF-TOKEN=${tok}`, 'x-csrf-token': 'ab'.repeat(32), 'x-xsrf-token': tok })
    expect(ctx.isValid).toBe(false)
  })

  test('cookie sem espaço após ";" é validado corretamente', async () => {
    const tok = 'cd'.repeat(32)
    const ctx = await validate('/api/users', { cookie: `a=1;XSRF-TOKEN=${tok}`, 'x-csrf-token': tok })
    expect(ctx.isValid).toBe(true)
  })
})
