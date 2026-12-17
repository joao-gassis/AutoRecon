"""Etapa 1 — Resolução DNS e verificação de acessibilidade do host.

Usa apenas a biblioteca padrão (``socket``):

* ``getaddrinfo`` para resolver IPv4/IPv6 (incluindo literais IP);
* ``gethostbyaddr`` (opcional) para reverse DNS, quando há IP resolvido;
* ``socket.create_connection`` em porta 80/443 como teste de acessibilidade
  (TCP connect simples, sem envio de dados).
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Optional

from ..config import DEFAULT_DNS_TIMEOUT
from ..exceptions import TargetResolutionError
from ..models import DnsResult
from ..target import Target


def resolve_target(target: Target, timeout: float = DEFAULT_DNS_TIMEOUT) -> DnsResult:
    """Resolve o alvo para IPv4/IPv6 e tenta o reverse DNS.

    Args:
        target: Alvo já validado.
        timeout: Timeout (segundos) da resolução.

    Raises:
        TargetResolutionError: Se o DNS não retornar nenhum endereço.
    """
    result = DnsResult(host=target.host, is_ip=target.is_ip)

    if target.is_ip:
        # IP literal: vai para a lista correta e tenta reverse DNS.
        try:
            ip_obj = ipaddress.ip_address(target.host)
            if ip_obj.version == 4:
                result.ipv4.append(str(ip_obj))
            else:
                result.ipv6.append(str(ip_obj))
        except ValueError as exc:  # pragma: no cover - já validado antes
            raise TargetResolutionError(f"IP inválido: {target.host}") from exc

        try:
            hostname, _, _ = socket.gethostbyaddr(target.host)
            result.reverse_name = hostname
        except (socket.herror, socket.gaierror, OSError):
            result.reverse_name = None
        return result

    # Hostname: getaddrinfo resolve A/AAAA de uma vez.
    old_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        infos = socket.getaddrinfo(
            target.host,
            None,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror as exc:
        raise TargetResolutionError(
            f"Não foi possível resolver o host '{target.host}': {exc.strerror or exc}"
        ) from exc
    except socket.timeout as exc:
        raise TargetResolutionError(
            f"Timeout ({timeout:.1f}s) ao resolver o DNS de '{target.host}'."
        ) from exc
    except OSError as exc:
        raise TargetResolutionError(
            f"Erro de rede ao resolver '{target.host}': {exc}"
        ) from exc
    finally:
        socket.setdefaulttimeout(old_timeout)

    seen_v4: set[str] = set()
    seen_v6: set[str] = set()
    for family, _type, _proto, _canonname, sockaddr in infos:
        ip = sockaddr[0]
        if family == socket.AF_INET:
            if ip not in seen_v4:
                seen_v4.add(ip)
                result.ipv4.append(ip)
        elif family == socket.AF_INET6:
            # Remove escopo/zona se houver (ex.: "fe80::1%eth0").
            ip = ip.split("%", 1)[0]
            if ip not in seen_v6:
                seen_v6.add(ip)
                result.ipv6.append(ip)

    if not result.resolved:
        raise TargetResolutionError(f"Nenhum endereço IP encontrado para '{target.host}'.")

    # Reverse DNS em melhor-esforço (não falha a coleta).
    try:
        hostname, _, _ = socket.gethostbyaddr(result.all_ips[0])
        result.reverse_name = hostname
    except (socket.herror, socket.gaierror, OSError):
        result.reverse_name = None

    return result


def check_tcp_reachability(
    ips: list[str],
    ports: tuple[int, ...] | list[int] = (443, 80),
    timeout: float = 3.0,
) -> tuple[bool, str, Optional[str]]:
    """Testa se o host aceita conexão TCP (sem enviar dados).

    Tenta cada IP/porta da lista até a primeira conexão bem-sucedida.

    Returns:
        Tupla ``(acessivel, detalhe, erro)``. ``detalhe`` descreve qual
        IP:porta respondeu (ou a última tentativa); ``erro`` só é preenchido
        se todas as tentativas falharem por erro de rede.
    """
    if not ips:
        return False, "Nenhum IP para testar.", "Sem IPs resolvidos"

    last_error: Optional[str] = None
    attempts: list[str] = []

    for ip in ips:
        for port in ports:
            attempts.append(f"{ip}:{port}")
            family = socket.AF_INET6 if ":" in ip else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            try:
                sock.connect((ip, port))
                return True, f"Conexão TCP aceita em {ip}:{port}", None
            except socket.timeout:
                last_error = f"timeout em {ip}:{port}"
            except ConnectionRefusedError:
                last_error = f"conexão recusada em {ip}:{port}"
            except OSError as exc:
                last_error = f"{ip}:{port}: {exc.strerror or exc}"
            finally:
                sock.close()

    detail = (
        "Nenhuma conexão aceita em "
        + ", ".join(attempts)
        + (f" ({last_error})" if last_error else "")
    )
    return False, detail, last_error
