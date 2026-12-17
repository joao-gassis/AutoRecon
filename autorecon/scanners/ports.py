"""Etapa 3 — Varredura leve de portas TCP (connect scan).

Estratégia:

* TCP *connect* puro via ``socket.connect_ex`` — não requer privilégios de
  root/administrador e não envia payloads de aplicação.
* Concorrência limitada com ``ThreadPoolExecutor`` (padrão: 50 workers) para
  terminar rápido sem sobrecarregar o alvo.
* Lista de portas configurável (padrão: ``config.COMMON_PORTS``).
* Timeout curto por porta (padrão: 0,5 s) — portas filtradas simplesmente
  ficam como "sem resposta", sem travar a coleta.
* Tratamento de ``KeyboardInterrupt``: interrompe a fila, aguarda as threads
  em andamento e retorna o que já foi coletado.
"""

from __future__ import annotations

import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Iterable, Optional

from ..config import (
    COMMON_PORTS,
    DEFAULT_MAX_WORKERS,
    DEFAULT_PORT_TIMEOUT,
)
from ..models import PortResult, PortScanResult
from ..utils import Spinner, clear_status_line, is_interactive


def _scan_one(
    host: str,
    port: int,
    timeout: float,
) -> PortResult:
    """Tenta uma conexão TCP em ``host:port`` e retorna o :class:`PortResult`."""
    service = COMMON_PORTS.get(port, "desconhecido")
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        code = sock.connect_ex((host, port))
        # connect_ex: 0 = sucesso; outros = recusa/timeout/filtro.
        if code == 0:
            return PortResult(port=port, service=service, open=True)
        return PortResult(port=port, service=service, open=False)
    except socket.timeout:
        return PortResult(port=port, service=service, open=False, error="timeout")
    except OSError as exc:
        return PortResult(
            port=port,
            service=service,
            open=False,
            error=exc.strerror or str(exc),
        )
    finally:
        sock.close()


def scan_ports(
    host: str,
    ports: Optional[Iterable[int]] = None,
    *,
    timeout: float = DEFAULT_PORT_TIMEOUT,
    max_workers: int = DEFAULT_MAX_WORKERS,
    progress: bool = True,
) -> PortScanResult:
    """Varre uma lista de portas TCP com connect scan.

    Args:
        host: IP (ou hostname já resolvido) a ser escaneado.
        ports: Portas a testar. Padrão: portas comuns em ``config``.
        timeout: Timeout (s) por porta.
        max_workers: Número máximo de threads simultâneas.
        progress: Exibe spinner com progresso no terminal.

    Returns:
        :class:`PortScanResult` com as portas abertas e o total testado.
    """
    port_list = sorted(set(int(p) for p in (ports if ports is not None else COMMON_PORTS)))
    result = PortScanResult(host=host, method="TCP connect (sem privilégios de root)")

    if not port_list:
        return result

    workers = max(1, min(int(max_workers), len(port_list)))
    start = time.monotonic()
    done = 0
    show_progress = progress and is_interactive()
    spinner = Spinner("Varredura TCP connect")
    interrupted = False

    executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="autorecon-port")
    try:
        futures = {
            executor.submit(_scan_one, host, port, timeout): port for port in port_list
        }
        for future in as_completed(futures):
            try:
                port_result = future.result()
            except KeyboardInterrupt:
                # Ctrl+C chegou enquanto uma thread terminava.
                raise
            except Exception as exc:  # falha inesperada em uma porta não aborta a varredura
                port = futures[future]
                port_result = PortResult(
                    port=port,
                    service=COMMON_PORTS.get(port, "desconhecido"),
                    open=False,
                    error=f"{type(exc).__name__}: {exc}",
                )
            result.scanned += 1
            done += 1
            if port_result.open:
                result.open_ports.append(port_result)
            else:
                result.closed_or_filtered.append(port_result)

            if show_progress:
                spinner.tick(f"[{done}/{len(port_list)}]")

    except KeyboardInterrupt:
        interrupted = True
        for future in futures:  # type: ignore[possibly-undefined]
            future.cancel()

    finally:
        executor.shutdown(wait=True, cancel_futures=True)
        if show_progress:
            clear_status_line()

    result.open_ports.sort(key=lambda p: p.port)
    result.elapsed_ms = int((time.monotonic() - start) * 1000)
    result.interrupted = interrupted
    if interrupted:
        # Marca a interrupção sem esconder o parcial coletado.
        result.method += " — interrompida pelo usuário"
    return result
