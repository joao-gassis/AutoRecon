# JOTTASCAN

O modo `--deep` também analisa JavaScript same-origin de forma limitada,
encontra rotas e parâmetros, redige indicadores de possíveis segredos e pode
comparar achados com um JSON anterior. Ele não executa scripts, não envia
payloads e não acessa domínios externos descobertos no código.

Para salvar JSON e destacar novidades em relação a uma execução anterior:

```powershell
& ".\.venv\Scripts\python.exe" -m autorecon scan 127.0.0.1 `
  --deep `
  --json-output resultado.json `
  --baseline reports/execucao-anterior.json
```

Reconhecimento de segurança para laboratórios e ambientes com autorização.

O JOTTASCAN ajuda a responder uma pergunta simples: **o que está visível no meu alvo e o que devo revisar primeiro?** Ele reúne informações de DNS, HTTP, TLS, portas TCP, arquivos públicos e sinais básicos de configuração. No final, gera um relatório Markdown com evidências e recomendações.

> **Use somente em máquinas, redes e aplicações que você possui ou tem autorização explícita para testar.** O projeto foi pensado para estudo, laboratório local e validação defensiva.

## O que ele verifica

- **DNS e conectividade:** endereços IPv4/IPv6, reverse DNS e acessibilidade.
- **HTTP/HTTPS:** status, redirecionamentos, título, servidor e tecnologias indicadas por cabeçalhos.
- **Cabeçalhos de segurança:** HSTS, CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP e CORP.
- **Sessão e autenticação, de forma passiva:** endpoints públicos de login, OAuth/OIDC/SAML e cookies sem `Secure`, `HttpOnly` ou `SameSite`.
- **Portas TCP:** 80 portas comuns usando TCP connect, sem raw socket e sem payload de aplicação.
- **Arquivos públicos:** 111 caminhos curados, incluindo configurações, logs, backups, documentação de APIs, métricas, endpoints de saúde e arquivos de identidade.
- **TLS e robots.txt:** disponíveis no modo `--deep`.
- **Relatório:** achados priorizados por severidade, evidências e sugestões de correção.

O scanner faz requisições HTTP `HEAD`/`GET` leves e conexões TCP. Ele não tenta senhas, não faz brute force, não explora vulnerabilidades, não injeta payloads e não faz crawling ilimitado.

## Instalação no Windows

No PowerShell:

```powershell
Set-Location "D:\Site Oficina\AutoRecon"
& ".\.venv\Scripts\python.exe" -m autorecon --help
```

Se o ambiente virtual ainda não existir:

```powershell
Set-Location "D:\Site Oficina\AutoRecon"
py -m venv .venv
& ".\.venv\Scripts\python.exe" -m pip install -e .
```

## Como executar

### Verificação padrão

```powershell
& ".\.venv\Scripts\python.exe" -m autorecon scan 127.0.0.1
```

O programa mostra o plano, pede a confirmação `sim` e salva o relatório em `reports/`.

### Verificação mais completa para o laboratório

```powershell
& ".\.venv\Scripts\python.exe" -m autorecon scan 127.0.0.1 `
  --deep `
  --output reports
```

O modo `--deep` acrescenta a inspeção do certificado TLS, a leitura de `robots.txt` e a classificação ampliada de exposições. Ele continua sendo um modo de auditoria passiva.

### Automação autorizada

Use `--yes` somente quando o alvo já estiver validado no seu laboratório:

```powershell
& ".\.venv\Scripts\python.exe" -m autorecon scan 127.0.0.1 --deep --yes
```

### Alvo HTTP local com porta específica

```powershell
& ".\.venv\Scripts\python.exe" -m autorecon scan http://127.0.0.1:8080 `
  --scheme http `
  --port 8080 `
  --deep
```

### Escolher portas e caminhos

```powershell
& ".\.venv\Scripts\python.exe" -m autorecon scan 127.0.0.1 `
  --ports 22,80,443,8080 `
  --paths /robots.txt,/login,/.well-known/openid-configuration
```

### Ajuda e testes

```powershell
& ".\.venv\Scripts\python.exe" -m autorecon scan --help
& ".\.venv\Scripts\python.exe" -m unittest discover -s tests
```

## Como ler a saída

O terminal foi organizado para responder rapidamente:

1. **Plano:** mostra alvo, protocolos, quantidade de portas e caminhos.
2. **DNS:** confirma como o alvo foi resolvido.
3. **HTTP/HTTPS:** destaca status, redirecionamentos e cabeçalhos ausentes.
4. **Portas:** lista portas abertas e o serviço provável.
5. **Superfície pública:** mostra somente recursos que responderam como públicos; 404 e 403 ficam no relatório para não poluir a tela.
6. **Resumo:** informa quantidade de achados, severidades e localização do relatório.

Exemplo resumido:

```text
3. HTTP/HTTPS
  ✓ HTTPS: HTTP 200 OK — Server: nginx
  ✗ Content-Security-Policy (ausente — risco Alta)

4. Superfície pública da aplicação
  · 111 caminhos consultados em 2 protocolo(s).
  ! 2 recurso(s) responderam como públicos e merecem revisão:
  ✓ /.env — HTTP 200 (842 B)
  ✓ /swagger.json — HTTP 200 (12 KB)

Resumo
  Achados: 4 (Alta: 2, Média: 1, Baixa: 1)
  ✓ Relatório salvo em: reports/jottascan_127.0.0.1_20261217.md
```

## Relatório

Cada execução cria um arquivo `.md` em `reports/`. Ele contém resumo executivo, evidências de DNS, HTTP, TLS, portas e arquivos públicos, cabeçalhos ausentes, cookies de sessão que precisam de revisão, recursos públicos classificados por risco, recomendações de mitigação, limitações e erros de cobertura.

Um achado não é prova automática de exploração. Ele é um sinal para revisão manual e correção dentro do escopo autorizado.

## Estrutura principal

```text
autorecon/
├── cli.py                    # comandos e saída do terminal
├── config.py                 # portas, caminhos e cabeçalhos padrão
├── recon.py                  # orquestração da execução
├── scanners/
│   ├── dns.py                # DNS e conectividade
│   ├── http.py               # HTTP/HTTPS e cabeçalhos
│   ├── ports.py              # TCP connect scan
│   ├── publicfiles.py        # caminhos públicos
│   └── offensive.py          # TLS, robots e fingerprint passivo
└── reporting/
    └── markdown_report.py    # relatório e priorização dos achados
```

## Limites de segurança

O JOTTASCAN não substitui um pentest completo. Ele não executa exploração, brute force, tentativa de credenciais, bypass de autenticação, fuzzing irrestrito, varredura de todas as 65535 portas, negação de serviço ou coleta fora do escopo.

Antes de testar:

1. defina o alvo e a janela de teste;
2. confirme que você tem autorização;
3. prefira `127.0.0.1`, VMs e redes isoladas;
4. guarde os relatórios e trate dados encontrados como sensíveis.

## Desenvolvimento

O projeto usa Python 3.10+ e a biblioteca padrão. Dependências opcionais estão em [requirements.txt](requirements.txt). Para rodar a suíte:

```powershell
& ".\.venv\Scripts\python.exe" -m unittest discover -s tests -v
```

Contribuições devem manter o foco educacional, defensivo e autorizado do projeto. Licença: [MIT](LICENSE).
