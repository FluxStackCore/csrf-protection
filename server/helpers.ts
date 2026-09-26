/**
 * Funções puras usadas pelo plugin CSRF (testáveis sem subir o servidor).
 */

import { randomBytes } from 'crypto'

/**
 * Verifica se `path` está excluído da validação CSRF.
 * Casa exatamente ou como prefixo seguido de '/': '/swagger' libera '/swagger' e
 * '/swagger/json', mas NÃO '/swaggerX'.
 */
export function isExcludedPath(path: string, excludePaths: readonly string[]): boolean {
  return excludePaths.some(p => {
    if (!p) return false
    const base = p.length > 1 && p.endsWith('/') ? p.slice(0, -1) : p
    if (path === base) return true
    const prefix = base.endsWith('/') ? base : base + '/'
    return path.startsWith(prefix)
  })
}

// U+2028/U+2029 são válidos em JSON mas quebram JS pré-ES2019 — escapados também.
const LINE_SEP = new RegExp(String.fromCharCode(0x2028), 'g')
const PARA_SEP = new RegExp(String.fromCharCode(0x2029), 'g')

/**
 * Serializa um valor como literal JS seguro para ser embutido em código gerado,
 * inclusive dentro de um <script> inline (escapa '<', U+2028 e U+2029).
 */
export function toJsLiteral(value: unknown): string {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(LINE_SEP, '\\u2028')
    .replace(PARA_SEP, '\\u2029')
}

/**
 * Gera o JS do hook client-side (`onEdenInit`) que injeta o header CSRF.
 *
 * - Os valores de config são interpolados via `toJsLiteral` (JSON.stringify), nunca crus.
 * - O patch de `window.fetch` só injeta o header quando a URL resolvida
 *   (`new URL(input, location.href)`) é same-origin — evita vazar o token para terceiros.
 * - Aceita `input` string, `URL` ou `Request` (método/headers do Request são respeitados).
 */
export function buildClientHookCode(cookieName: string, headerName: string): string {
  return `
        // CSRF Protection: auto-inject token header on state-changing same-origin requests
        (async function() {
          var COOKIE_NAME = ${toJsLiteral(cookieName)};
          var HEADER_NAME = ${toJsLiteral(headerName)};
          var loc = window.location;

          function getMetaToken() {
            var m = document.querySelector('meta[name="csrf-token"]');
            return m ? m.getAttribute('content') : null;
          }
          function readCookie(name) {
            var parts = (document.cookie || '').split(';');
            for (var i = 0; i < parts.length; i++) {
              var eq = parts[i].indexOf('=');
              if (eq === -1) continue;
              if (parts[i].slice(0, eq).trim() !== name) continue;
              var raw = parts[i].slice(eq + 1).trim();
              try { return decodeURIComponent(raw); } catch (e) { return raw; }
            }
            return null;
          }
          function getCsrfToken() {
            // Cookie primeiro; fallback: token injetado pelo SSR no <meta> (zero round-trip).
            return readCookie(COOKIE_NAME) || getMetaToken();
          }
          function isRequest(input) {
            return typeof Request !== 'undefined' && input instanceof Request;
          }
          function isSameOrigin(input) {
            try {
              var raw = isRequest(input) ? input.url : String(input);
              return new URL(raw, loc.href).origin === loc.origin;
            } catch (e) {
              return false;
            }
          }

          // Só busca um token se não houver nem no cookie nem no <meta> do SSR.
          if (!getCsrfToken()) {
            try { await window.fetch('/api/__csrf', { credentials: 'include' }); } catch (e) {}
          }

          // Patch global fetch: adiciona o header CSRF em POST/PUT/PATCH/DELETE same-origin
          var originalFetch = window.fetch;
          window.fetch = function(input, init) {
            var method = ((init && init.method) || (isRequest(input) ? input.method : 'GET') || 'GET').toUpperCase();
            if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS' && isSameOrigin(input)) {
              var token = getCsrfToken();
              if (token) {
                var headers = new Headers((init && init.headers) || (isRequest(input) ? input.headers : undefined) || {});
                headers.set(HEADER_NAME, token);
                init = Object.assign({}, init || {}, { headers: headers });
              }
            }
            return originalFetch.call(this, input, init);
          };
        })();
      `
}

export interface ResolveSecretOptions {
  signed: boolean
  secret?: string
  isProduction: boolean
  logger: { warn(message: string): void }
}

/**
 * Resolve o secret do HMAC para o modo assinado.
 * - signed=false → undefined (modo double-submit simples).
 * - signed=true + secret → secret.
 * - signed=true sem secret em dev → secret efêmero (aleatório) + aviso no log.
 * - signed=true sem secret em produção → erro claro no setup.
 */
export function resolveSigningSecret(opts: ResolveSecretOptions): string | undefined {
  if (!opts.signed) return undefined
  if (opts.secret) return opts.secret
  if (opts.isProduction) {
    throw new Error(
      '[csrf-protection] signed=true exige um secret em produção. Defina CSRF_SECRET ' +
      '(ex.: `openssl rand -hex 32`) ou desative CSRF_SIGNED.'
    )
  }
  opts.logger.warn(
    '[csrf-protection] signed=true sem CSRF_SECRET: usando secret efêmero (dev). ' +
    'Tokens serão invalidados a cada restart e não funcionam entre instâncias.'
  )
  return randomBytes(32).toString('hex')
}
