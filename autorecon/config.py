"""Configurações padrão e constantes do AutoRecon.

Todos os valores abaixo são propositalmente conservadores: listas curtas,
timeouts curtos e sem qualquer técnica invasiva. Ajuste via CLI conforme
necessário (veja ``autorecon/cli.py``).
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Identificação e user-agent
# ---------------------------------------------------------------------------

USER_AGENT = (
    "AutoRecon/1.0 (+laboratory-authorized-recon; https://github.com/) "
    "python-urllib"
)

# ---------------------------------------------------------------------------
# Portas TCP comuns (varredura TCP connect, sem privilégios de root)
# ---------------------------------------------------------------------------
# Lista curta e configurável cobrindo os serviços mais comuns em laboratórios
# e ambientes web. A varredura usa ``socket.connect_ex``, que não exige
# raw sockets nem privilégios administrativos.

COMMON_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    24: "Priv-mail",
    25: "SMTP",
    26: "RSFTP",
    37: "Time",
    53: "DNS",
    67: "DHCP server",
    68: "DHCP client",
    69: "TFTP",
    80: "HTTP",
    88: "Kerberos",
    110: "POP3",
    111: "RPCBind",
    119: "NNTP",
    123: "NTP",
    135: "MSRPC",
    137: "NetBIOS-NS",
    138: "NetBIOS-DGM",
    139: "NetBIOS-SSN",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    500: "IKE",
    514: "Syslog",
    587: "SMTP submission",
    636: "LDAPS",
    873: "rsync",
    902: "VMware server",
    989: "FTPS data",
    990: "FTPS control",
    993: "IMAPS",
    995: "POP3S",
    1080: "SOCKS proxy",
    1433: "MSSQL",
    1521: "Oracle",
    1723: "PPTP",
    2049: "NFS",
    2375: "Docker (sem TLS)",
    2376: "Docker (TLS)",
    3000: "Dev server (Node)",
    3306: "MySQL",
    3389: "RDP",
    4000: "Dev server",
    5000: "Flask/Dev server",
    5432: "PostgreSQL",
    5672: "AMQP",
    5900: "VNC",
    5985: "WinRM HTTP",
    5986: "WinRM HTTPS",
    6379: "Redis",
    6443: "Kubernetes API",
    8000: "HTTP alternativo",
    8008: "HTTP alternativo",
    8080: "HTTP proxy/alternativo",
    8081: "HTTP alternativo",
    8443: "HTTPS alternativo",
    8888: "Jupyter/HTTP alternativo",
    9000: "Portainer/PHP-FPM",
    9090: "Prometheus/HTTP",
    9200: "Elasticsearch",
    9300: "Elasticsearch cluster",
    11211: "Memcached",
    15672: "RabbitMQ management",
    27017: "MongoDB",
    27018: "MongoDB shard",
    50000: "SAP",
    50070: "Hadoop NameNode",
    61616: "ActiveMQ",
    62078: "Veeam",
    49152: "Windows RPC dinâmico",
    49153: "Windows RPC dinâmico",
    49154: "Windows RPC dinâmico",
    49155: "Windows RPC dinâmico",
    49156: "Windows RPC dinâmico",
    49157: "Windows RPC dinâmico",
}

# Lista de portas "sensíveis" que merecem destaque caso estejam abertas em
# um alvo público (apenas informativo; não altera a varredura).
HIGH_RISK_PORTS: frozenset[int] = frozenset(
    {23, 445, 2375, 3389, 5900, 6379, 9200, 27017}
)

# ---------------------------------------------------------------------------
# Timeouts e limites (segundos)
# ---------------------------------------------------------------------------

DEFAULT_PORT_TIMEOUT = 0.5  # timeout por porta (connect)
DEFAULT_HTTP_TIMEOUT = 8.0  # timeout por requisição HTTP
DEFAULT_DNS_TIMEOUT = 5.0  # timeout de resolução DNS
DEFAULT_MAX_WORKERS = 50  # threads simultâneas na varredura de portas
DEFAULT_MAX_RESPONSE_MB = 1.0  # limite de leitura de arquivos públicos

# ---------------------------------------------------------------------------
# Arquivos públicos comuns
# ---------------------------------------------------------------------------
# Caminhos conhecidos e leves: só arquivos-texto padrão. Nenhuma lista de
# diretórios ou brute force é realizada.

COMMON_PATHS: tuple[str, ...] = (
    "/robots.txt",
    "/sitemap.xml",
    "/security.txt",
    "/.well-known/security.txt",
    "/.well-known/change-password",
    "/.well-known/assetlinks.json",
    "/.well-known/apple-app-site-association",
    "/.well-known/nodeinfo",
    "/.well-known/webfinger",
    "/humans.txt",
    "/ads.txt",
    "/favicon.ico",
    "/manifest.json",
    "/browserconfig.xml",
    "/crossdomain.xml",
    "/clientaccesspolicy.xml",
    "/sitemap_index.xml",
    "/sitemap.txt",
    "/feed.xml",
    "/rss.xml",
    "/atom.xml",
    "/opensearch.xml",
    "/api-docs",
    "/swagger.json",
    "/swagger.yaml",
    "/openapi.json",
    "/openapi.yaml",
    "/health",
    "/healthz",
    "/readyz",
    "/livez",
    "/status",
    "/server-status",
    "/server-info",
    "/.git/HEAD",
    "/.git/config",
    "/.env",
    "/.env.example",
    "/config.json",
    "/config.yaml",
    "/config.yml",
    "/package.json",
    "/composer.json",
    "/go.mod",
    "/Dockerfile",
    "/docker-compose.yml",
    "/docker-compose.yaml",
    "/backup.zip",
    "/backup.tar.gz",
    "/site-backup.zip",
    "/database.sql",
    "/dump.sql",
    "/install.php",
    "/error.log",
    "/access.log",
    "/CHANGELOG.md",
    "/README.md",
    "/LICENSE",
    "/wp-config.php",
    "/xmlrpc.php",
    "/wp-json/",
    "/graphql",
    "/.DS_Store",
    "/security.md",
    "/.well-known/host-meta",
    "/.well-known/host-meta.json",
    "/.well-known/mta-sts.txt",
    "/.well-known/security.txt.bak",
    "/sitemap.xml.gz",
    "/index.xml",
    "/feed.json",
    "/api",
    "/api/",
    "/api/v1/",
    "/graphql/",
    "/graphiql",
    "/swagger-ui/",
    "/redoc",
    "/docs",
    "/metrics",
    "/actuator/health",
    "/actuator/env",
    "/debug",
    "/debug/vars",
    "/trace",
    "/.htaccess",
    "/.htpasswd",
    "/web.config",
    "/phpinfo.php",
    "/info.php",
    "/test.php",
    "/debug.log",
    "/npm-debug.log",
    "/yarn-error.log",
    "/.npmrc",
    "/.pypirc",
    "/login",
    "/signin",
    "/sign-in",
    "/auth/login",
    "/api/auth",
    "/api/auth/login",
    "/oauth/authorize",
    "/oauth/token",
    "/.well-known/openid-configuration",
    "/.well-known/jwks.json",
    "/saml/metadata",
    "/register",
    "/signup",
    "/forgot-password",
    "/reset-password",
)

# ---------------------------------------------------------------------------
# Cabeçalhos de segurança avaliados
# ---------------------------------------------------------------------------
# Cada tupla: (nome_do_cabeçalho, severidade_se_ausente, mitigação sugerida).

SECURITY_HEADERS: tuple[tuple[str, str, str], ...] = (
    (
        "Strict-Transport-Security",
        "Alta",
        "Defina HSTS (ex.: `max-age=31536000; includeSubDomains`).",
    ),
    (
        "Content-Security-Policy",
        "Alta",
        "Defina uma CSP restritiva (ex.: `default-src 'self'`).",
    ),
    (
        "X-Frame-Options",
        "Média",
        "Use `X-Frame-Options: DENY` ou `SAMEORIGIN` (ou `frame-ancestors`).",
    ),
    (
        "X-Content-Type-Options",
        "Baixa",
        "Use `X-Content-Type-Options: nosniff`.",
    ),
    (
        "Referrer-Policy",
        "Baixa",
        "Use `Referrer-Policy: strict-origin-when-cross-origin`.",
    ),
    (
        "Permissions-Policy",
        "Baixa",
        "Restrinja recursos com `Permissions-Policy` (ex.: `camera=()`).",
    ),
    (
        "Cross-Origin-Opener-Policy",
        "Baixa",
        "Use `Cross-Origin-Opener-Policy: same-origin`.",
    ),
    (
        "Cross-Origin-Resource-Policy",
        "Baixa",
        "Use `Cross-Origin-Resource-Policy: same-origin`.",
    ),
)

# Cabeçalhos cuja *presença* indica possível vazamento de informação.

INFO_DISCLOSURE_HEADERS: tuple[str, ...] = (
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "x-drupal-cache",
    "x-debug-token",
)

# ---------------------------------------------------------------------------
# Saída e log
# ---------------------------------------------------------------------------

DEFAULT_REPORT_DIR = "reports"
REDIRECT_LIMIT = 5  # redirecionamentos HTTP seguidos (não seguimos cross-host)
