"""Cliente HTTP(S) leve com fallback automático para ``requests``.

* Se o pacote ``requests`` estiver instalado, usamos ele (TLS, redirects e
  gerenciamento de exceções mais robustos).
* Caso contrário, caímos para ``urllib.request`` da biblioteca padrão.

Em ambos os casos:
- o ``User-Agent`` é identificável e educado;
- redirecionamentos entre hosts *diferentes* (potencial software malicioso)
  são bloqueados (o alvo autorizado não inclui o domínio de destino);
- redirecionamentos ``https -> http`` também são bloqueados (downgrade);
- o corpo é lido com limite máximo (proteção contra respostas gigantes);
- o TLS usa como fallback o CA bundle do ``certifi`` quando disponível
  (importante em instalações embarcadas no Windows).
"""

from __future__ import annotations

import socket
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

from .config import DEFAULT_HTTP_TIMEOUT, DEFAULT_MAX_RESPONSE_MB, REDIRECT_LIMIT, USER_AGENT

# ---------------------------------------------------------------------------
# Backend opcional: requests
# ---------------------------------------------------------------------------

try:  # pragma: no cover - depende do ambiente
    import requests as _requests  # type: ignore
except Exception:  # pragma: no cover
    _requests = None  # type: ignore

try:  # pragma: no cover - depende do ambiente
    import certifi as _certifi  # type: ignore
except Exception:  # pragma: no cover
    _certifi = None  # type: ignore


def backend_name() -> str:
    """Nome do backend HTTP selecionado (``requests`` ou ``urllib``)."""
    return "requests" if _requests is not None else "urllib"


def _is_local_host(url: str) -> bool:
    """Indica se o host da URL é loopback/IP literal (não passa por proxy)."""
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    if host in ("localhost", "::1"):
        return True
    try:
        import ipaddress

        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _ssl_context() -> ssl.SSLContext:
    """Contexto TLS com verificação de certificado e CA bundle confiável."""
    cafile = None
    if _certifi is not None:
        try:
            cafile = _certifi.where()
        except Exception:
            cafile = None
    if cafile:
        return ssl.create_default_context(cafile=cafile)
    return ssl.create_default_context()


# ---------------------------------------------------------------------------
# Resultado normalizado de uma requisição
# ---------------------------------------------------------------------------

@dataclass
class HttpResult:
    """Resposta HTTP normalizada (headers em minúsculas, corpo limitado)."""

    url: str
    final_url: str
    status_code: int | None = None
    reason: str = ""
    headers: dict[str, str] | None = None
    body: str = ""
    redirect_chain: list[dict[str, Any]] | None = None
    error: str | None = None
    elapsed_ms: int = 0
    truncated: bool = False

    def __post_init__(self) -> None:
        if self.headers is None:
            self.headers = {}
        if self.redirect_chain is None:
            self.redirect_chain = []


def _same_host(url_a: str, url_b: str) -> bool:
    """Compara hosts (ignorando esquema/porta) para decidir sobre redirects."""
    try:
        host_a = (urlsplit(url_a).hostname or "").lower()
        host_b = (urlsplit(url_b).hostname or "").lower()
    except ValueError:
        return False
    return bool(host_a) and host_a == host_b


def _is_https_to_http(old_url: str, new_url: str) -> bool:
    try:
        return urlsplit(old_url).scheme == "https" and urlsplit(new_url).scheme == "http"
    except ValueError:
        return False


def _normalize_headers(headers: Any) -> dict[str, str]:
    """Converte headers (dict-like) para minúsculas/chaves únicas."""
    out: dict[str, str] = {}
    items = headers.items() if hasattr(headers, "items") else []
    for key, value in items:
        k = str(key).strip().lower()
        v = str(value).strip()
        # Em caso de cabeçalhos repetidos, preservamos todos.
        if k in out:
            out[k] = f"{out[k]}, {v}"
        else:
            out[k] = v
    return out


def http_request(
    method: str,
    url: str,
    *,
    timeout: float = DEFAULT_HTTP_TIMEOUT,
    max_bytes: int | None = None,
    max_redirects: int = REDIRECT_LIMIT,
    user_agent: str = USER_AGENT,
) -> HttpResult:
    """Executa uma requisição HTTP(S) ``GET`` ou ``HEAD`` com segurança.

    Redirects só são seguidos se permanecerem no mesmo host e sem downgrade
    ``https -> http``. Exceções de rede são convertidas em ``HttpResult``
    com o campo ``error`` preenchido (nunca propagadas como traceback).
    """
    if max_bytes is None:
        max_bytes = int(DEFAULT_MAX_RESPONSE_MB * 1024 * 1024)

    start = time.monotonic()
    try:
        if _requests is not None:
            result = _http_request_requests(
                method, url, timeout, max_bytes, max_redirects, user_agent
            )
        else:
            result = _http_request_urllib(method, url, timeout, max_bytes, user_agent)
    except Exception as exc:  # pragma: no cover - guarda-chuva de segurança
        result = HttpResult(
            url=url,
            final_url=url,
            error=f"{type(exc).__name__}: {exc}",
        )
    result.elapsed_ms = int((time.monotonic() - start) * 1000)
    return result


# ---------------------------------------------------------------------------
# Backend urllib (biblioteca padrão)
# ---------------------------------------------------------------------------

class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Limita redirects e bloqueia cross-host / downgrade HTTPS->HTTP."""

    max_repeats = 1
    max_redirections = REDIRECT_LIMIT

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        new_url = urljoin(req.full_url, newurl)
        old_url = req.full_url

        if not _same_host(old_url, new_url):
            raise urllib.error.HTTPError(
                new_url,
                code,
                f"Redirecionamento bloqueado para outro host: {new_url}",
                headers,
                fp,
            )
        if _is_https_to_http(old_url, new_url):
            raise urllib.error.HTTPError(
                new_url,
                code,
                f"Downgrade HTTPS->HTTP bloqueado: {new_url}",
                headers,
                fp,
            )
        return super().redirect_request(req, fp, code, msg, headers, new_url)


def _build_opener(url: str, handlers: list[Any]) -> urllib.request.OpenerDirector:
    """Monta o opener; ignora proxies de ambiente para loopback/IP literal."""
    if _is_local_host(url):
        # Evita que proxies de ambiente (HTTP_PROXY) desviem requisições
        # feitas a IPs literais/loopback, comuns em laboratórios locais.
        return urllib.request.build_opener(urllib.request.ProxyHandler({}), *handlers)
    return urllib.request.build_opener(*handlers)


def _urllib_open(
    method: str,
    url: str,
    timeout: float,
    user_agent: str,
    handlers: list[Any],
):
    """Abre uma requisição urllib com cabeçalhos padrão do AutoRecon."""
    opener = _build_opener(url, handlers)
    request = urllib.request.Request(url, method=method.upper())
    request.add_header("User-Agent", user_agent)
    request.add_header("Accept", "*/*")
    request.add_header("Connection", "close")
    return opener.open(request, timeout=timeout)


def _final_url(opener_response: Any, fallback: str) -> str:
    """URL final após redirects, sem usar ``geturl()`` (deprecado)."""
    return getattr(opener_response, "url", None) or fallback


def _http_request_urllib(
    method: str,
    url: str,
    timeout: float,
    max_bytes: int,
    user_agent: str,
) -> HttpResult:
    redirect_chain: list[dict[str, Any]] = []

    handlers: list[Any] = [_SafeRedirectHandler()]
    if url.lower().startswith("https://"):
        handlers.append(urllib.request.HTTPSHandler(context=_ssl_context()))

    try:
        with _urllib_open(method, url, timeout, user_agent, handlers) as response:
            raw = response.read(max_bytes + 1) if method.upper() != "HEAD" else b""
            truncated = len(raw) > max_bytes
            body_bytes = raw[:max_bytes]
            headers = _normalize_headers(dict(response.headers.items()))
            return HttpResult(
                url=url,
                final_url=_final_url(opener_response=response, fallback=url),
                status_code=response.status,
                reason=str(response.reason or ""),
                headers=headers,
                body=body_bytes.decode("utf-8", errors="replace").strip(),
                redirect_chain=redirect_chain,
                truncated=truncated,
            )
    except urllib.error.HTTPError as exc:
        # HTTPError é uma resposta válida (4xx/5xx) ou um bloqueio de redirect.
        try:
            raw = exc.read(max_bytes + 1) or b""
        except Exception:
            raw = b""
        truncated = len(raw) > max_bytes
        does_redirect_marker = "bloqueado" in str(exc.reason)
        err = str(exc.reason) if does_redirect_marker else None
        headers = _normalize_headers(dict(exc.headers.items())) if exc.headers else {}
        return HttpResult(
            url=url,
            final_url=exc.url or url,
            status_code=exc.code,
            reason=str(exc.reason or ""),
            headers=headers,
            body=raw[:max_bytes].decode("utf-8", errors="replace").strip(),
            redirect_chain=redirect_chain,
            error=err,
            truncated=truncated,
        )
    except urllib.error.URLError as exc:
        return HttpResult(url=url, final_url=url, error=_describe_url_error(exc.reason))
    except TimeoutError as exc:
        return HttpResult(url=url, final_url=url, error=f"timeout após {timeout:.1f}s ({exc})")
    except socket.timeout:
        return HttpResult(url=url, final_url=url, error=f"timeout após {timeout:.1f}s")
    except ssl.SSLError as exc:
        return HttpResult(url=url, final_url=url, error=f"erro SSL/TLS: {exc}")
    except ValueError as exc:
        return HttpResult(url=url, final_url=url, error=f"URL inválida: {exc}")


# ---------------------------------------------------------------------------
# Backend requests (opcional)
# ---------------------------------------------------------------------------

def _http_request_requests(
    method: str,
    url: str,
    timeout: float,
    max_bytes: int,
    max_redirects: int,
    user_agent: str,
) -> HttpResult:
    redirect_chain: list[dict[str, Any]] = []
    session = _requests.Session()  # type: ignore[union-attr]
    session.headers.update({"User-Agent": user_agent, "Accept": "*/*"})
    session.max_redirects = max_redirects

    current_url = url
    current_method = method.upper()
    try:
        for _ in range(max_redirects + 1):
            response = session.request(
                current_method,
                current_url,
                timeout=(timeout, timeout),
                allow_redirects=False,
                stream=True,
                verify=True,
            )
            headers = _normalize_headers(response.headers)
            location = headers.get("location")

            if response.is_redirect and location:
                new_url = urljoin(current_url, location)
                redirect_chain.append(
                    {
                        "from": current_url,
                        "to": new_url,
                        "status": response.status_code,
                    }
                )
                if not _same_host(current_url, new_url):
                    response.close()
                    session.close()
                    return HttpResult(
                        url=url,
                        final_url=new_url,
                        status_code=response.status_code,
                        reason="Redirecionamento cross-host bloqueado",
                        headers=headers,
                        redirect_chain=redirect_chain,
                        error=f"Redirecionamento bloqueado para outro host: {new_url}",
                    )
                if _is_https_to_http(current_url, new_url):
                    response.close()
                    session.close()
                    return HttpResult(
                        url=url,
                        final_url=new_url,
                        status_code=response.status_code,
                        reason="Downgrade HTTPS->HTTP bloqueado",
                        headers=headers,
                        redirect_chain=redirect_chain,
                        error=f"Downgrade HTTPS->HTTP bloqueado: {new_url}",
                    )
                response.close()
                current_url = new_url
                # 303 e 301/302 em POST viram GET; aqui só fazemos GET/HEAD.
                continue

            # Resposta final (não-redirect).
            if current_method == "HEAD":
                body = ""
                truncated = False
            else:
                chunks: list[bytes] = []
                total = 0
                truncated = False
                for chunk in response.iter_content(chunk_size=8192):
                    if not chunk:
                        continue
                    chunks.append(chunk)
                    total += len(chunk)
                    if total > max_bytes:
                        truncated = True
                        break
                body = b"".join(chunks)[:max_bytes].decode("utf-8", errors="replace").strip()

            status = response.status_code
            reason = response.reason or ""
            response.close()
            session.close()
            return HttpResult(
                url=url,
                final_url=current_url,
                status_code=status,
                reason=str(reason),
                headers=headers,
                body=body,
                redirect_chain=redirect_chain,
                truncated=truncated,
            )

        session.close()
        return HttpResult(
            url=url,
            final_url=current_url,
            error=f"Muitos redirecionamentos (>{max_redirects})",
            redirect_chain=redirect_chain,
        )
    except Exception as exc:
        session.close()
        return HttpResult(
            url=url,
            final_url=current_url,
            error=_describe_requests_error(exc),
            redirect_chain=redirect_chain,
        )


def _describe_url_error(reason: Any) -> str:
    """Traduz erros de ``urllib``/``socket`` para mensagens amigáveis."""
    text = str(reason)
    if isinstance(reason, socket.timeout):
        return "timeout"
    lowered = text.lower()
    if "timed out" in lowered or "timeout" in lowered:
        return "timeout"
    if "refused" in lowered:
        return "conexão recusada"
    if "name or service not known" in lowered or "getaddrinfo" in lowered:
        return "DNS não resolvido"
    if "certificate" in lowered or "ssl" in lowered:
        return f"erro SSL/TLS: {text}"
    return text


def _describe_requests_error(exc: Exception) -> str:
    """Traduz exceções do ``requests`` para mensagens amigáveis."""
    name = type(exc).__name__
    if name == "ConnectTimeout" or name == "ReadTimeout":
        return "timeout"
    if name == "ConnectionError":
        return "falha de conexão"
    if name == "SSLError":
        return f"erro SSL/TLS: {exc}"
    if name == "TooManyRedirects":
        return "muitos redirecionamentos"
    return f"{name}: {exc}"
