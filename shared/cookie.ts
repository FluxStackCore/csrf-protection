/**
 * Parse de cookie compartilhado entre server e client (sem dependências de Node).
 */

/** Decodifica percent-encoding sem lançar: em caso de sequência inválida devolve o valor cru. */
export function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value)
  } catch {
    return value
  }
}

/**
 * Extrai o valor de um cookie específico do header `Cookie` (ou de `document.cookie`).
 * Robusto a separadores sem espaço (`a=1;b=2`), espaços extras e percent-encoding.
 */
export function parseCookie(cookieHeader: string | undefined | null, name: string): string | undefined {
  if (!cookieHeader) return undefined
  for (const part of cookieHeader.split(';')) {
    const eq = part.indexOf('=')
    if (eq === -1) continue
    if (part.slice(0, eq).trim() !== name) continue
    return safeDecode(part.slice(eq + 1).trim())
  }
  return undefined
}
