/**
 * FluxStack CSRF Protection Plugin
 * Double-Submit Cookie pattern — stateless, no server-side storage needed.
 */

import type { Plugin, PluginContext, ValidationContext } from '@fluxstack/plugin-kit'

import { Elysia, t } from 'elysia'
import { CsrfService } from './server/CsrfService'
import { csrfConfig, isProductionEnv } from './config'
import { parseCookie } from './shared/cookie'
import { buildClientHookCode, isExcludedPath, resolveSigningSecret } from './server/helpers'
import pkg from './package.json'

// Resolved config values with fallbacks
const COOKIE_NAME = csrfConfig.cookieName ?? 'XSRF-TOKEN'
const HEADER_NAME = (csrfConfig.headerName ?? 'X-CSRF-Token').toLowerCase()
// O axios e o HttpClient do Angular leem o cookie `XSRF-TOKEN` e mandam este header sozinhos.
const XSRF_HEADER_NAME = 'x-xsrf-token'
const TOKEN_LENGTH = csrfConfig.tokenLength ?? 32
const SAFE_METHODS = csrfConfig.safeMethods ?? ['GET', 'HEAD', 'OPTIONS']
const EXCLUDE_PATHS = csrfConfig.excludePaths ?? ['/api/health', '/api/auth/info', '/swagger', '/api/live/sse/send', '/api/live/http/send', '/api/live/http/close']
const SAME_SITE = csrfConfig.sameSite ?? 'strict'
const SECURE = csrfConfig.secure ?? false
const COOKIE_PATH = csrfConfig.path ?? '/'
const SIGNED = csrfConfig.signed ?? false

let csrfService: CsrfService


export const csrfProtectionPlugin: Plugin = {
  name: 'csrf-protection',
  version: pkg.version, // fonte única: package.json
  description: 'CSRF protection using the Double-Submit Cookie pattern',
  author: 'FluxStack Team',
  priority: 90,
  category: 'security',
  tags: ['csrf', 'security', 'middleware'],
  dependencies: [],

  setup: async (context: PluginContext) => {
    if (!csrfConfig.enabled) {
      context.logger.info('Proteção CSRF desligada pela configuração')
      return
    }

    // Modo assinado (opt-in): em produção sem secret lança erro claro aqui no setup.
    const secret = resolveSigningSecret({
      signed: SIGNED,
      secret: csrfConfig.secret,
      isProduction: isProductionEnv,
      logger: context.logger,
    })
    csrfService = new CsrfService({ tokenLength: TOKEN_LENGTH, secret })

    ;(global as Record<string, unknown>).csrfService = csrfService

    if (!(global as Record<string, unknown>).__fluxstackPlugins) {
      (global as Record<string, unknown>).__fluxstackPlugins = []
    }
    ;((global as Record<string, unknown>).__fluxstackPlugins as Array<Record<string, string>>).push({
      name: 'CSRF Protection',
      status: 'Active',
      details: `cookie=${COOKIE_NAME} header=${HEADER_NAME}${SIGNED ? ' signed' : ''}`,
    })

    // Só para o FluxStack 1.25 e anteriores: a partir do 1.26 o framework traz esse código e ignora este registro.
    const clientHooks = (context as any).clientHooks as { register(hook: string, code: string): void } | undefined
    if (clientHooks) {
      // Valores de config vão escapados (JSON.stringify) e o patch só atua em same-origin.
      clientHooks.register('onEdenInit', buildClientHookCode(COOKIE_NAME, HEADER_NAME))
      context.logger.info('CSRF: o fetch do navegador manda o token sozinho')
    }

  },

  // Elysia sub-app: GET /api/__csrf to issue a CSRF token
  // @ts-ignore - plugin property is supported by the framework
  plugin: new Elysia({ prefix: '/api', tags: ['Security'] })
    .get('/__csrf', ({ cookie }) => {
      if (!csrfService) {
        return { token: '' }
      }

      const existing = cookie[COOKIE_NAME]?.value as string | undefined

      // Só reaproveita o cookie existente se tiver o formato gerado pelo serviço
      // (e HMAC válido no modo assinado). Caso contrário, emite um novo.
      if (existing && csrfService.isValidFormat(existing)) {
        return { token: existing }
      }

      const token = csrfService.generateToken()
      cookie[COOKIE_NAME]!.set({
        value: token,
        httpOnly: false,
        sameSite: SAME_SITE,
        secure: SECURE,
        path: COOKIE_PATH,
      })

      return { token }
    }, {
      detail: {
        summary: 'Obter o token CSRF',
        description: 'Devolve o token e grava o cookie `XSRF-TOKEN`. Repita o valor no header `X-CSRF-Token` (ou `X-XSRF-TOKEN`, que o axios já manda) em todo pedido que grava (POST, PUT, PATCH, DELETE).',
        tags: ['Security'],
      },
      response: t.Object({
        token: t.String(),
      }),
    }),

  // Validate CSRF token on state-changing requests
  onRequestValidation: async (context: ValidationContext) => {
    if (!csrfConfig.enabled || !csrfService) return

    const method = context.method.toUpperCase()

    // Skip safe methods
    if (SAFE_METHODS.includes(method)) return

    // Skip excluded paths
    if (isExcludedPath(context.path, EXCLUDE_PATHS)) return

    // Extract tokens
    const cookieHeader = context.headers['cookie']
    const cookieToken = parseCookie(cookieHeader, COOKIE_NAME)
    const headerToken = context.headers[HEADER_NAME] ?? context.headers[XSRF_HEADER_NAME]

    // Validate
    if (!cookieToken || !headerToken) {
      context.isValid = false
      context.errors.push({
        field: 'csrf',
        message: `Falta o token CSRF: peça um em GET /api/__csrf e mande no header ${csrfConfig.headerName ?? 'X-CSRF-Token'}`,
        code: 'CSRF_TOKEN_MISSING',
      })
      return
    }

    if (!csrfService.validateToken(cookieToken, headerToken)) {
      context.isValid = false
      context.errors.push({
        field: 'csrf',
        message: 'Token CSRF inválido: peça outro em GET /api/__csrf',
        code: 'CSRF_TOKEN_INVALID',
      })
    }
  },
}

export default csrfProtectionPlugin
