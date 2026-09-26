/**
 * CSRF Token Service
 * Handles token generation and validation using the Double-Submit Cookie pattern.
 *
 * Dois modos:
 * - Não assinado (default): token = hex aleatório; validação = cookie === header (timing-safe).
 * - Assinado (opt-in, `secret` definido): token = `random.hmac(random)`; validação exige
 *   cookie === header E HMAC válido — um atacante que consiga plantar um cookie
 *   (ex.: via subdomínio) não consegue forjar um token aceito sem conhecer o secret.
 */

import { createHmac, randomBytes, timingSafeEqual } from 'crypto'

export interface CsrfServiceOptions {
  tokenLength: number
  /** Secret do HMAC. Quando presente, ativa o modo assinado. */
  secret?: string
}

function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false
  try {
    return timingSafeEqual(Buffer.from(a, 'utf-8'), Buffer.from(b, 'utf-8'))
  } catch {
    return false
  }
}

export class CsrfService {
  private tokenLength: number
  private secret: string | undefined
  private randomPattern: RegExp

  constructor(options: CsrfServiceOptions) {
    this.tokenLength = options.tokenLength
    this.secret = options.secret || undefined
    this.randomPattern = new RegExp(`^[0-9a-f]{${this.tokenLength * 2}}$`)
  }

  /** true quando o modo assinado (HMAC) está ativo. */
  get signed(): boolean {
    return this.secret !== undefined
  }

  private sign(random: string): string {
    return createHmac('sha256', this.secret!).update(random).digest('hex')
  }

  /** Generate a cryptographically random hex token (assinado se houver secret). */
  generateToken(): string {
    const random = randomBytes(this.tokenLength).toString('hex')
    return this.secret ? `${random}.${this.sign(random)}` : random
  }

  /**
   * Verifica se o token tem o formato gerado por este serviço
   * (e, no modo assinado, se o HMAC confere).
   */
  isValidFormat(token: string | undefined | null): boolean {
    if (!token || typeof token !== 'string') return false
    if (!this.secret) return this.randomPattern.test(token)

    const dot = token.indexOf('.')
    if (dot === -1) return false
    const random = token.slice(0, dot)
    const mac = token.slice(dot + 1)
    if (!this.randomPattern.test(random) || !/^[0-9a-f]{64}$/.test(mac)) return false
    return safeEqual(mac, this.sign(random))
  }

  /**
   * Timing-safe comparison of cookie token vs header token.
   * No modo assinado também exige HMAC válido.
   */
  validateToken(cookieValue: string | undefined, headerValue: string | undefined): boolean {
    if (!cookieValue || !headerValue) return false
    if (!safeEqual(cookieValue, headerValue)) return false
    if (this.secret) return this.isValidFormat(cookieValue)
    return true
  }

  /** Build the Set-Cookie header value for a CSRF token. */
  buildCookieHeader(
    token: string,
    cookieName: string,
    options: { sameSite: string; secure: boolean; path: string }
  ): string {
    const parts = [
      `${cookieName}=${token}`,
      `Path=${options.path}`,
      `SameSite=${options.sameSite}`,
    ]
    if (options.secure) parts.push('Secure')
    // NOT httpOnly — client JS must be able to read the cookie
    return parts.join('; ')
  }
}
