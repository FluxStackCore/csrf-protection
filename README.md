# @fluxstack/plugin-csrf-protection

Proteção CSRF para FluxStack usando o padrão **Double-Submit Cookie** (stateless, sem storage no servidor).

## Instalação

```bash
bun add @fluxstack/plugin-csrf-protection
```

Registre o plugin no app FluxStack (ele é descoberto pelo `plugin-kit`):

```ts
import csrfProtectionPlugin from '@fluxstack/plugin-csrf-protection'
```

## Como funciona

1. `GET /api/__csrf` emite um token e seta o cookie `XSRF-TOKEN` (não `httpOnly`, para o JS ler).
   Se já houver um cookie **com formato válido**, ele é reaproveitado; caso contrário, um novo é gerado.
2. O hook client (`onEdenInit`) patcha `window.fetch` e adiciona o header `X-CSRF-Token` em
   requests `POST/PUT/PATCH/DELETE` **same-origin** (nunca cross-origin). O token vem do cookie
   ou do `<meta name="csrf-token">` injetado pelo SSR.
3. Em `onRequestValidation`, requests com método não seguro (fora de `excludePaths`) precisam ter
   cookie e header iguais (comparação timing-safe). Falha → `CSRF_TOKEN_MISSING` / `CSRF_TOKEN_INVALID`.

Helpers client: `import { getToken, getHeaders, ensureToken } from '@fluxstack/plugin-csrf-protection/client'`.

## Configuração (env)

| Variável | Default | Descrição |
|---|---|---|
| `CSRF_ENABLED` | `true` | Liga/desliga o plugin |
| `CSRF_COOKIE_NAME` | `XSRF-TOKEN` | Nome do cookie |
| `CSRF_HEADER_NAME` | `X-CSRF-Token` | Nome do header (case-insensitive) |
| `CSRF_TOKEN_LENGTH` | `32` | Bytes aleatórios do token (hex = 2× chars) |
| `CSRF_SAFE_METHODS` | `GET,HEAD,OPTIONS` | Métodos não validados |
| `CSRF_EXCLUDE_PATHS` | `/api/health,/api/auth/info,/swagger,/api/live/sse/send,/api/live/http/send,/api/live/http/close` | Paths excluídos (exato ou prefixo seguido de `/`). Os POSTs dos transportes SSE e HTTP dos Live Components já é autenticado por token secreto em header customizado (`X-Live-Session`), que outra origem não consegue enviar. |
| `CSRF_SAME_SITE` | `strict` | `strict` \| `lax` \| `none` |
| `CSRF_SECURE` | `true` em produção, `false` fora | Flag `Secure` do cookie |
| `CSRF_PATH` | `/` | `Path` do cookie |
| `CSRF_SIGNED` | `false` | Ativa o modo assinado (HMAC) |
| `CSRF_SECRET` | — | Secret do HMAC (obrigatório em produção com `CSRF_SIGNED=true`) |

**`secure`:** fora de produção fica `false` para funcionar em `http://localhost` (navegadores
descartam cookies `Secure` em HTTP). Em produção o default é `true`; só desative atrás de um proxy
que termine TLS se souber o que está fazendo.

## Modo assinado (`CSRF_SIGNED=true`)

O double-submit simples é vulnerável se um atacante conseguir **plantar** o cookie (ex.: via
subdomínio comprometido ou cookie tossing): ele escolhe o valor e envia o mesmo no header.
No modo assinado o token é `random.hmac_sha256(secret, random)` e o servidor exige cookie === header
**e** HMAC válido — sem o secret não dá para forjar um token aceito.

- Produção sem `CSRF_SECRET` → erro no setup.
- Dev sem `CSRF_SECRET` → secret efêmero + aviso (tokens invalidam a cada restart / não valem entre instâncias).
- É **opt-in** porque tokens gerados fora do plugin (ex.: o SSR do app FluxStack em
  `app/client/src/framework/csrf.ts`, que usa `randomBytes(32).toString('hex')`) são hex simples e
  seriam rejeitados. Ao ativar, gere o token do SSR com o serviço do plugin
  (`globalThis.csrfService.generateToken()`).

## Testes

```bash
bun install
bun run test
bun run typecheck
```
