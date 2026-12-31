# @fluxstack/plugin-csrf-protection

**Impede que outro site envie formulários em nome do seu usuário.**

O navegador manda os cookies de login em qualquer pedido para o seu servidor, até nos que partem de uma página maliciosa. Este plugin para o [FluxStack](https://github.com/FluxStackCore/FluxStack) exige, nos pedidos que gravam, uma prova de que eles saíram do seu próprio site. A técnica é o **double-submit cookie**: nada fica guardado no servidor.

Projetos criados com `bunx create-fluxstack` já vêm com ele ligado.

## Instalação

```bash
bun add @fluxstack/plugin-csrf-protection
```

Registre em `app/server/index.ts`, junto dos outros plugins:

```ts
import { csrfProtectionPlugin } from '@fluxstack/plugin-csrf-protection'

const framework = new FluxStackFramework()
  .use(csrfProtectionPlugin)
```

E autorize o pacote no `.env`:

```bash
PLUGINS_ALLOWED=@fluxstack/plugin-csrf-protection
```

As telas não mudam: o token vai nos `fetch` sozinho.

## Como funciona

1. `GET /api/__csrf` emite um token e grava o cookie `XSRF-TOKEN`, que o JavaScript da página consegue ler. Se já existe um cookie com formato válido, ele é reaproveitado.
2. No navegador, o `fetch` ganha o header `X-CSRF-Token` aos pedidos `POST`, `PUT`, `PATCH` e `DELETE` **para o mesmo site**, nunca para outros. O token vem do cookie. A partir do FluxStack 1.26, esse código é do próprio framework e entra pelo build. Nas versões anteriores, o plugin o manda como texto, que uma Content-Security-Policy sem `'unsafe-eval'` bloqueia.
3. O servidor compara cookie e header, em tempo constante. Se um faltar, a resposta é `CSRF_TOKEN_MISSING`; se forem diferentes, `CSRF_TOKEN_INVALID`. Um site estranho não consegue ler o cookie, então não consegue montar o header.

O servidor aceita também o header `X-XSRF-TOKEN`: o **axios** e o `HttpClient` do Angular leem o cookie `XSRF-TOKEN` e o mandam sozinhos, sem configuração.

Para montar pedidos à mão, use os helpers do navegador:

```ts
import { ensureToken, getHeaders, getToken } from '@fluxstack/plugin-csrf-protection/client'
```

No FluxStack, um pedido com `Authorization: Bearer` e sem cookie não precisa do token: não há cookie para abusar. Quem faz essa dispensa é o framework, não o plugin.

## Configuração

| Variável | Padrão | Para que serve |
|---|---|---|
| `CSRF_ENABLED` | `true` | Liga ou desliga o plugin |
| `CSRF_COOKIE_NAME` | `XSRF-TOKEN` | Nome do cookie |
| `CSRF_HEADER_NAME` | `X-CSRF-Token` | Nome do header; maiúsculas não importam |
| `CSRF_TOKEN_LENGTH` | `32` | Bytes aleatórios do token (em hexadecimal, o dobro de caracteres) |
| `CSRF_SAFE_METHODS` | `GET,HEAD,OPTIONS` | Métodos que não são conferidos |
| `CSRF_EXCLUDE_PATHS` | veja abaixo | Caminhos que não são conferidos: o exato ou o que vem depois dele com `/` |
| `CSRF_SAME_SITE` | `strict` | `strict`, `lax` ou `none` |
| `CSRF_SECURE` | `true` em produção, `false` fora dela | Marca o cookie como `Secure` |
| `CSRF_PATH` | `/` | `Path` do cookie |
| `CSRF_SIGNED` | `false` | Liga o modo assinado |
| `CSRF_SECRET` | vazio | Segredo do modo assinado; obrigatório em produção com `CSRF_SIGNED=true` |

**Caminhos excluídos por padrão:** `/api/health`, `/api/auth/info`, `/swagger`, `/api/live/sse/send`, `/api/live/http/send` e `/api/live/http/close`. Os três últimos são os `POST` dos Live Components por SSE e HTTP, já autenticados por um token secreto no header `X-Live-Session`, que outra origem não consegue enviar.

**`CSRF_SECURE`:** o navegador descarta cookies `Secure` em HTTP, por isso ele fica desligado em `http://localhost`. Em produção, mantenha ligado.

## Modo assinado

O double-submit simples tem um ponto fraco: quem consegue **plantar** um cookie no seu domínio, por exemplo a partir de um subdomínio invadido, escolhe o valor e manda o mesmo no header.

Com `CSRF_SIGNED=true`, o token passa a ser `random.hmac_sha256(secret, random)`. O servidor exige que cookie e header sejam iguais **e** que a assinatura seja válida. Sem o segredo, não dá para fabricar um token.

- Em produção sem `CSRF_SECRET`, o plugin não sobe.
- Em desenvolvimento sem `CSRF_SECRET`, ele usa um segredo temporário e avisa. Os tokens perdem a validade a cada reinício e não valem em outra instância.
- Tokens gerados fora do plugin são recusados. As páginas do FluxStack 1.24 já usam o token assinado do plugin; em versões anteriores, ligar este modo recusa os envios feitos a partir da página.

## Desenvolvimento

```bash
bun install
bun run test
bun run typecheck
```

## Licença

MIT
