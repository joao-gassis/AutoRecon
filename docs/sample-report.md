# Relatório de Reconhecimento — AutoRecon

**Alvo:** `127.0.0.1`  
**Início:** 2026-12-17 12:37:22 UTC  
**Duração:** 0.94 s  
**Ferramenta:** AutoRecon v1.0.0  

> ⚠️ **Aviso legal:** este relatório foi gerado para um teste de reconhecimento **autorizado** em laboratório ou ambiente com permissão por escrito. Não utilize estas informações para acessar sistemas sem autorização.

## 1. Resumo executivo

A coleta de reconhecimento leve do alvo `127.0.0.1` foi concluída em 0.94 s e produziu **13 achado(s)**. Com base na ausência de cabeçalhos de segurança, portas expostas e arquivos públicos acessíveis, a postura observada recebeu **43/100 (Ruim)**.

| Severidade | Quantidade |
| --- | ---: |
| 🔴 Crítica | 0 |
| 🟠 Alta | 2 |
| 🟡 Média | 0 |
| 🔵 Baixa | 9 |
| ⚪ Info | 2 |

### Visão geral das etapas

| Etapa | Resultado |
| --- | --- |
| 1. Resolução DNS | `127.0.0.1` — acessível (TCP): **sim** |
| 2. Cabeçalhos HTTP/HTTPS | HTTP 200 (nginx/1.25) |
| 3. Varredura de portas | 4 testadas — abertas: **8092** |
| 4. Arquivos públicos | HTTP `/robots.txt`, HTTP `/sitemap.xml`, HTTP `/.well-known/security.txt`, HTTP `/.well-known/change-password` |

### Principais pontos de atenção

- 🟠 Alta — **Content-Security-Policy ausente (HTTP)**
- 🟠 Alta — **Strict-Transport-Security ausente (HTTP)**

## 2. Evidências técnicas

### 2.1 Resolução DNS e acessibilidade

| Campo | Valor |
| --- | --- |
| Host analisado | `127.0.0.1` |
| É endereço IP literal | sim |
| IPv4 | `127.0.0.1` |
| IPv6 | — |
| Reverse DNS (PTR) | `DESKTOP-2RJQBKU` |
| Acessibilidade (TCP) | ✅ acessível — Conexão TCP aceita em 127.0.0.1:8092 |

### 2.2 Sondagem HTTP/HTTPS

| Esquema | URL testada | Status | Servidor | Redireciona para | Observação |
| --- | --- | ---: | --- | --- | --- |
| HTTP | `http://127.0.0.1:8092/` | 200 OK | nginx/1.25 | `—` | título: Lab Exemplo |

### 2.3 Cabeçalhos de segurança

#### HTTP — `http://127.0.0.1:8092/`

| Cabeçalho | Status | Valor observado | Risco se ausente |
| --- | --- | --- | --- |
| `Strict-Transport-Security` | ❌ Ausente | — | Alta |
| `Content-Security-Policy` | ❌ Ausente | — | Alta |
| `X-Frame-Options` | ✅ Presente | `DENY` | — |
| `X-Content-Type-Options` | ✅ Presente | `nosniff` | — |
| `Referrer-Policy` | ❌ Ausente | — | Baixa |
| `Permissions-Policy` | ❌ Ausente | — | Baixa |
| `Cross-Origin-Opener-Policy` | ❌ Ausente | — | Baixa |
| `Cross-Origin-Resource-Policy` | ❌ Ausente | — | Baixa |

**Cabeçalhos informativos (tecnologia identificada):**

- `server: nginx/1.25`
- `x-powered-by: Express`

_Resultado: 2/8 cabeçalhos de segurança presentes._

### 2.4 Varredura de portas TCP (connect)

- **Host:** `127.0.0.1`  
- **Método:** TCP connect (sem privilégios de root)  
- **Portas testadas:** 4  
- **Tempo:** 515 ms

| Porta | Serviço provável | Estado |
| ---: | --- | --- |
| 8092/tcp | desconhecido | ✅ aberta |

### 2.5 Arquivos públicos comuns

**Base:** `http://127.0.0.1:8092` (8 caminho(s) verificado(s), 344 ms)

| Caminho | Status HTTP | Acessível | Content-Type | Tamanho |
| --- | ---: | --- | --- | ---: |
| `/robots.txt` | 200 | ✅ sim | text/plain | 49 B |
| `/sitemap.xml` | 200 | ✅ sim | application/xml | 85 B |
| `/security.txt` | 200 | ⚠️ não (HTML genérico) | text/html; charset=utf-8 | 112 B |
| `/.well-known/security.txt` | 200 | ✅ sim | text/plain | 100 B |
| `/.well-known/change-password` | 200 | ✅ sim | text/html; charset=utf-8 | 112 B |
| `/humans.txt` | 200 | ⚠️ não (HTML genérico) | text/html; charset=utf-8 | 66 B |
| `/ads.txt` | 200 | ⚠️ não (HTML genérico) | text/html; charset=utf-8 | 112 B |
| `/favicon.ico` | 200 | ⚠️ não (HTML genérico) | text/html; charset=utf-8 | 112 B |

**Trecho de `/robots.txt`:**

```text
User-agent: *
Disallow: /admin
Disallow: /backup
```

**Trecho de `/sitemap.xml`:**

```text
<?xml version='1.0'?><urlset><url><loc>http://lab.exemplo.local/</loc></url></urlset>
```

**Trecho de `/.well-known/security.txt`:**

```text
Contact: mailto:security@lab.exemplo.local
Expires: 2030-01-01T00:00:00Z
Preferred-Languages: pt-BR
```

**Trecho de `/.well-known/change-password`:**

```text
<!doctype html><html><head><title>Lab Exemplo</title></head><body><h1>Ambiente de Laboratorio</h1></body></html>
```

## 3. Achados detalhados

| # | Severidade | Categoria | Achado | Evidência | Recomendação |
| ---: | --- | --- | --- | --- | --- |
| 1 | 🟠 Alta | Cabeçalho de segurança | Content-Security-Policy ausente (HTTP) | Cabeçalho `Content-Security-Policy` não encontrado na resposta HTTP 200 de `http://127.0.0.1:8092/`. | Defina uma CSP restritiva (ex.: `default-src 'self'`). |
| 2 | 🟠 Alta | Cabeçalho de segurança | Strict-Transport-Security ausente (HTTP) | Cabeçalho `Strict-Transport-Security` não encontrado na resposta HTTP 200 de `http://127.0.0.1:8092/`. | Defina HSTS (ex.: `max-age=31536000; includeSubDomains`). |
| 3 | 🔵 Baixa | Arquivo público | Arquivo público acessível: `/.well-known/change-password` | HTTP 200 — text/html; charset=utf-8 — 112 bytes | Revise o conteúdo para garantir que não exponha caminhos internos, diretórios administrativos ou endpoints que ampliem a superfície de ataque. |
| 4 | 🔵 Baixa | Arquivo público | Arquivo público acessível: `/robots.txt` | HTTP 200 — text/plain — 49 bytes | Revise o conteúdo para garantir que não exponha caminhos internos, diretórios administrativos ou endpoints que ampliem a superfície de ataque. |
| 5 | 🔵 Baixa | Arquivo público | Arquivo público acessível: `/sitemap.xml` | HTTP 200 — application/xml — 85 bytes | Revise o conteúdo para garantir que não exponha caminhos internos, diretórios administrativos ou endpoints que ampliem a superfície de ataque. |
| 6 | 🔵 Baixa | Cabeçalho de segurança | Cross-Origin-Opener-Policy ausente (HTTP) | Cabeçalho `Cross-Origin-Opener-Policy` não encontrado na resposta HTTP 200 de `http://127.0.0.1:8092/`. | Use `Cross-Origin-Opener-Policy: same-origin`. |
| 7 | 🔵 Baixa | Cabeçalho de segurança | Cross-Origin-Resource-Policy ausente (HTTP) | Cabeçalho `Cross-Origin-Resource-Policy` não encontrado na resposta HTTP 200 de `http://127.0.0.1:8092/`. | Use `Cross-Origin-Resource-Policy: same-origin`. |
| 8 | 🔵 Baixa | Cabeçalho de segurança | Permissions-Policy ausente (HTTP) | Cabeçalho `Permissions-Policy` não encontrado na resposta HTTP 200 de `http://127.0.0.1:8092/`. | Restrinja recursos com `Permissions-Policy` (ex.: `camera=()`). |
| 9 | 🔵 Baixa | Cabeçalho de segurança | Referrer-Policy ausente (HTTP) | Cabeçalho `Referrer-Policy` não encontrado na resposta HTTP 200 de `http://127.0.0.1:8092/`. | Use `Referrer-Policy: strict-origin-when-cross-origin`. |
| 10 | 🔵 Baixa | Exposição de informação | Cabeçalho `server` revela tecnologia (HTTP) | `server: nginx/1.25` | Remova ou genericize o cabeçalho em produção. |
| 11 | 🔵 Baixa | Exposição de informação | Cabeçalho `x-powered-by` revela tecnologia (HTTP) | `x-powered-by: Express` | Remova ou genericize o cabeçalho em produção. |
| 12 | ⚪ Info | Arquivo público | Arquivo público acessível: `/.well-known/security.txt` | HTTP 200 — text/plain — 100 bytes | Revise o conteúdo para garantir que não exponha caminhos internos, diretórios administrativos ou endpoints que ampliem a superfície de ataque. |
| 13 | ⚪ Info | Porta exposta | Porta 8092/desconhecido aberta | TCP connect bem-sucedido em 127.0.0.1:8092. | Confirme se o serviço é intencional. Aplique firewall por padrão e permita apenas origens confiáveis. |

### Recomendações rápidas de mitigação

1. **Cabeçalho de segurança — Content-Security-Policy ausente (HTTP)**: Defina uma CSP restritiva (ex.: `default-src 'self'`).
2. **Cabeçalho de segurança — Strict-Transport-Security ausente (HTTP)**: Defina HSTS (ex.: `max-age=31536000; includeSubDomains`).
3. **Arquivo público — Arquivo público acessível: `/.well-known/change-password`**: Revise o conteúdo para garantir que não exponha caminhos internos, diretórios administrativos ou endpoints que ampliem a superfície de ataque.
4. **Cabeçalho de segurança — Cross-Origin-Opener-Policy ausente (HTTP)**: Use `Cross-Origin-Opener-Policy: same-origin`.
5. **Cabeçalho de segurança — Cross-Origin-Resource-Policy ausente (HTTP)**: Use `Cross-Origin-Resource-Policy: same-origin`.
6. **Cabeçalho de segurança — Permissions-Policy ausente (HTTP)**: Restrinja recursos com `Permissions-Policy` (ex.: `camera=()`).
7. **Cabeçalho de segurança — Referrer-Policy ausente (HTTP)**: Use `Referrer-Policy: strict-origin-when-cross-origin`.
8. **Exposição de informação — Cabeçalho `server` revela tecnologia (HTTP)**: Remova ou genericize o cabeçalho em produção.
9. **Porta exposta — Porta 8092/desconhecido aberta**: Confirme se o serviço é intencional. Aplique firewall por padrão e permita apenas origens confiáveis.

## 4. Metodologia, limitações e erros

- **Escopo:** coleta passiva/ativa leve — resolução DNS, sondagem HTTP(S), varredura TCP connect de uma lista curta de portas e verificação de arquivos públicos padrão.
- **Fora do escopo:** exploração de vulnerabilidades, força bruta, fuzzing de diretórios, envio de payloads maliciosos, engenharia social.
- **Limitações:** os resultados refletem apenas a lista de portas e cabeçalhos configurada; um resultado vazio não garante que o alvo é seguro. Bloqueios de WAF/CDN podem alterar ou mascarar respostas.

### Erros ou avisos durante a execução

- Nenhum erro não-fatal registrado.

> Este relatório foi gerado automaticamente pelo AutoRecon. Valide cada achado antes de agir; não o utilize sem autorização.
