"""Etapa 4 — Identificação de arquivos públicos comuns.

Apenas faz requisições ``GET`` a caminhos conhecidos e padrão
(``/robots.txt``, ``/.well-known/security.txt`` etc.) no host autorizado.
Não realiza brute force, nem fuzzing de diretórios, nem wordlists externas.

Para cada arquivo retornamos:

* status HTTP (2xx = público; 200 com HTML de erro é marcado como
  "não verificável" quando o ``Content-Type`` é ``text/html`` e o caminho
  esperado não é HTML);
* ``Content-Type`` e tamanho;
* um trecho inicial saneado (máximo ~1 KB) para o relatório.
"""

from __future__ import annotations

import time
from typing import Optional

from ..config import COMMON_PATHS, DEFAULT_HTTP_TIMEOUT
from ..http_util import http_request
from ..models import PublicFileResult, PublicFileScanResult
from ..target import Target

# Formatos esperados por caminho, usados para detectar "soft 404"
# (um 200 com página HTML genérica onde se espera outro tipo de conteúdo).
# ``None`` significa: qualquer 2xx conta como acessível.
_EXPECTED_KIND: dict[str, str] = {
    "/robots.txt": "text",
    "/security.txt": "text",
    "/.well-known/security.txt": "text",
    "/ads.txt": "text",
    "/humans.txt": "text",
    "/sitemap.xml": "xml",
    "/favicon.ico": "binary",
    "/.well-known/change-password": "redirect",
    "/login": "html",
    "/signin": "html",
    "/sign-in": "html",
    "/auth/login": "html",
    "/api/auth": "json",
    "/api/auth/login": "json",
    "/oauth/authorize": "html",
    "/oauth/token": "json",
    "/.well-known/openid-configuration": "json",
    "/.well-known/jwks.json": "json",
    "/saml/metadata": "xml",
    "/register": "html",
    "/signup": "html",
    "/forgot-password": "html",
    "/reset-password": "html",
}

_MAX_PREVIEW_CHARS = 1000


def _sanitize_preview(text: str, limit: int = _MAX_PREVIEW_CHARS) -> str:
    """Remove caracteres de controle e limita o tamanho para o relatório."""
    cleaned = "".join(ch for ch in text if ch.isprintable() or ch in "\n\t")
    # Colapsa linhas em branco múltiplas.
    lines = [line.rstrip() for line in cleaned.splitlines()]
    compact = "\n".join(lines).strip()
    if len(compact) > limit:
        compact = compact[:limit].rstrip() + "\n…"
    return compact


def _looks_like_soft_404(path: str, content_type: str, body: str) -> bool:
    """Detecta respostas 200 genéricas (página HTML de erro).

    * Arquivos texto (robots.txt, sitemap.xml etc.): qualquer resposta HTML
      indica soft-404.
    * ``/favicon.ico``: esperamos conteúdo binário (``image/*``).
    * ``/.well-known/change-password``: é um caminho HTML/redirect legítimo
      por especificação, então só é soft-404 se o corpo não tiver conteúdo.
    """
    ctype = content_type.lower()
    head = body.lstrip()[:200].lower()
    looks_html = "html" in ctype or head.startswith("<!doctype html") or head.startswith("<html")
    kind = _EXPECTED_KIND.get(path, "text")

    if kind == "redirect":
        # Página HTML legítima: só é soft-404 se estiver vazia.
        return not body.strip()
    if kind == "binary":
        return looks_html
    if kind == "html":
        # PÃ¡ginas de login podem ser HTML legÃ­timo. Exija indicadores de
        # autenticaÃ§Ã£o para nÃ£o marcar toda rota desconhecida como achado.
        normalized = body.lower()
        auth_markers = ("login", "signin", "sign-in", "password", "senha", "oauth", "saml")
        return not body.strip() or "not found" in normalized or "404" in normalized or not any(
            marker in normalized for marker in auth_markers
        )
    if kind == "json":
        return looks_html
    return looks_html


def check_public_files(
    target: Target,
    *,
    scheme: str = "https",
    timeout: float = DEFAULT_HTTP_TIMEOUT,
    port: Optional[int] = None,
    paths: Optional[list[str]] = None,
) -> PublicFileScanResult:
    """Verifica os arquivos públicos padrão no host autorizado.

    Args:
        target: Alvo validado.
        scheme: Esquema a usar (``http``/``https``).
        timeout: Timeout por arquivo.
        port: Porta explícita (se não informada, usa ``target.port_hint``).
        paths: Caminhos a verificar (padrão: ``config.COMMON_PATHS``).

    Returns:
        :class:`PublicFileScanResult` com o resultado de cada caminho.
    """
    host_for_url = target.host
    if ":" in host_for_url and not host_for_url.startswith("["):
        host_for_url = f"[{host_for_url}]"
    chosen_port = port if port is not None else target.port_hint
    authority = f"{host_for_url}:{chosen_port}" if chosen_port else host_for_url
    base_url = f"{scheme}://{authority}"

    paths_to_check = list(paths) if paths is not None else list(COMMON_PATHS)
    scan = PublicFileScanResult(scheme=scheme, base_url=base_url)
    start = time.monotonic()

    for path in paths_to_check:
        url = base_url + path
        result = http_request("GET", url, timeout=timeout)
        file_result = PublicFileResult(path=path, url=url)

        if result.error is not None:
            file_result.error = result.error
        else:
            file_result.status_code = result.status_code
            file_result.content_type = result.headers.get("content-type", "")
            len_header = result.headers.get("content-length")
            if len_header and len_header.isdigit():
                file_result.content_length = int(len_header)
            else:
                file_result.content_length = len(result.body.encode("utf-8"))
            file_result.preview = _sanitize_preview(result.body)

            if result.status_code is not None and 200 <= result.status_code < 300:
                if _looks_like_soft_404(path, file_result.content_type, result.body):
                    # Resposta HTML genérica: não consideramos arquivo exposto.
                    file_result.accessible = False
                    file_result.error = "resposta 200 genérica (HTML/soft-404) — não é o arquivo esperado"
                else:
                    file_result.accessible = True

        scan.files.append(file_result)
        scan.checked += 1

    scan.elapsed_ms = int((time.monotonic() - start) * 1000)
    return scan
