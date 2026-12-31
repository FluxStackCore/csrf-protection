# Changelog

## 1.3.2

### Mudou
- O `message` dos erros 400 está em português: "Falta o token CSRF: peça um em GET /api/__csrf e mande no header X-CSRF-Token" e "Token CSRF inválido: peça outro em GET /api/__csrf". Os códigos `CSRF_TOKEN_MISSING` e `CSRF_TOKEN_INVALID` não mudaram: compare por eles, não pelo texto.

### Corrigido
- O servidor aceita o token também no header `X-XSRF-TOKEN`. O axios lê o cookie `XSRF-TOKEN` e manda esse header sozinho; antes, todo `axios.post` recebia 400 `CSRF_TOKEN_MISSING`. A comparação com o cookie é a mesma.
- O pacote traz tipos gerados (`.d.ts`). Antes o `tsc` lia o código-fonte e falhava com `moduleResolution: nodenext`.
- README: a partir do FluxStack 1.26 o código do navegador é do framework, e o texto que este plugin registra só é usado nas versões anteriores. Nada muda no plugin.
- `npm pack` sempre monta `dist/` antes de empacotar.
- Pede `@fluxstack/config` 1.1 ou mais novo: os tipos gerados usam os dele.

## 1.3.0 — 2026-12-27

### Adicionado
- `/api/live/sse/send`, `/api/live/http/send` e `/api/live/http/close` nos paths excluídos por
  padrão: os transportes SSE e HTTP dos Live Components autenticam cada POST com um token de sessão secreto no header `X-Live-Session`.

### Segurança
- O patch de `window.fetch` só injeta o header CSRF quando a URL resolvida
  (`new URL(input, location.href)`) é same-origin. Antes o token vazava para qualquer
  destino cross-origin. Suporta `input` string, `URL` e `Request` (método e headers do
  `Request` são respeitados).
- Valores de config (`cookieName`, `headerName`) são interpolados no JS gerado via
  `JSON.stringify` (+ escape de `<`, U+2028, U+2029) — sem injeção de código.
- `GET /api/__csrf` só reaproveita o cookie existente se ele tiver o formato gerado pelo
  serviço; valores arbitrários plantados pelo atacante são substituídos por um novo token.
- Exclusão de paths casa exato ou prefixo seguido de `/` (`/swagger` não libera mais `/swaggerX`).
- Novo modo assinado opt-in (`CSRF_SIGNED=true` + `CSRF_SECRET`): token = `random.hmac(random)`;
  a validação exige cookie === header (timing-safe) **e** HMAC válido. Em produção sem secret o
  setup falha com erro claro; em dev é usado um secret efêmero com aviso no log.

### Correções
- `GET /api/__csrf` aparece uma vez só no Swagger, com descrição em português.
- Parse de cookie robusto (`split(';')` + `trim`, `decodeURIComponent` seguro) no server,
  no hook gerado e em `client/init.ts`.
- `version` do plugin agora é lido do `package.json` (antes estava fixo em `1.0.0`).

- Fora do Bun, as entradas do pacote apontam para o JavaScript de `dist/`. Antes apontavam para
  TypeScript, que o Node recusa dentro de `node_modules`.

### Outros
- Novo `CsrfService.isValidFormat(token)` e getter `signed`.
- Scripts `test` (`bun test`) e `typecheck`; `@types/node` em devDependencies.
- README.md e CHANGELOG.md.
