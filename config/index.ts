/**
 * CSRF Protection Plugin Configuration
 * Uses @fluxstack/config declarative config system
 */

import { defineConfig, config } from '@fluxstack/config'

// Auto-detect production environment for secure cookie default.
// Fora de produção `secure` fica false para funcionar em http://localhost; em produção
// o default é true (sobrescreva com CSRF_SECURE).
const isProduction = typeof process !== 'undefined'
  && (process.env.NODE_ENV === 'production' || process.env.BUN_ENV === 'production')

const csrfConfigSchema = {
  enabled: config.boolean('CSRF_ENABLED', true),
  cookieName: config.string('CSRF_COOKIE_NAME', 'XSRF-TOKEN'),
  headerName: config.string('CSRF_HEADER_NAME', 'X-CSRF-Token'),
  tokenLength: config.number('CSRF_TOKEN_LENGTH', 32),
  safeMethods: config.array('CSRF_SAFE_METHODS', ['GET', 'HEAD', 'OPTIONS']),
  excludePaths: config.array('CSRF_EXCLUDE_PATHS', ['/api/health', '/api/auth/info', '/swagger', '/api/live/sse/send', '/api/live/http/send', '/api/live/http/close']),
  sameSite: config.enum('CSRF_SAME_SITE', ['strict', 'lax', 'none'] as const, 'strict'),
  secure: config.boolean('CSRF_SECURE', isProduction),
  path: config.string('CSRF_PATH', '/'),
  // Modo assinado (HMAC) — opt-in. Com signed=false mantém o double-submit simples,
  // compatível com tokens hex gerados fora do plugin (ex.: SSR do app FluxStack).
  signed: config.boolean('CSRF_SIGNED', false),
  // Secret do HMAC (obrigatório em produção quando signed=true).
  secret: config.string('CSRF_SECRET', ''),
} as const

/** true quando NODE_ENV/BUN_ENV = production. */
export const isProductionEnv = isProduction

export const csrfConfig = defineConfig(csrfConfigSchema)

export type CsrfConfig = typeof csrfConfig
export default csrfConfig
