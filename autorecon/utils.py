"""Utilitários de terminal e pequenas funções auxiliares.

As funções de saída usam apenas ``print`` e códigos ANSI opcionais. Por padrão
não dependem de ``colorama`` (Windows 10+ com terminal moderno entende ANSI,
e usamos ``colorama`` automaticamente se estiver instalado).
"""

from __future__ import annotations

import shutil
import sys
import time
from typing import Iterable

# ---------------------------------------------------------------------------
# Cores ANSI (opcionais)
# ---------------------------------------------------------------------------

_COLORS = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "blue": "\033[34m",
    "magenta": "\033[35m",
    "cyan": "\033[36m",
    "white": "\033[37m",
}

_enabled = True


def enable_color(use_color: bool) -> None:
    """Ativa ou desativa códigos ANSI globalmente."""
    global _enabled
    _enabled = bool(use_color)


def _supports_color() -> bool:
    """Heurística conservadora para saber se o stdout aceita ANSI."""
    if not sys.stdout.isatty():
        return False
    if sys.platform == "win32":
        # Windows 10+ (build >= 10586) suporta ANSI no console moderno.
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
            mode = ctypes.c_uint32()
            if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                return False
            # ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
            if mode.value & 0x0004:
                return True
            if kernel32.SetConsoleMode(handle, mode.value | 0x0004):
                return True
            return False
        except Exception:
            return False
    return True


def colorize(text: str, *styles: str) -> str:
    """Aplica estilos (ex.: ``'bold'``, ``'green'``) ao texto, se habilitado."""
    if not _enabled or not styles:
        return text
    prefix = "".join(_COLORS.get(s, "") for s in styles)
    if not prefix:
        return text
    return f"{prefix}{text}{_COLORS['reset']}"


def configure_terminal(use_color: bool | None = None, stream: object | None = None) -> None:
    """Configura o terminal: codificação UTF-8, cores e width.

    Args:
        use_color: Força ativar/desativar cores; ``None`` = auto-detectar.
        stream: Stream de saída a ser configurado (padrão: ``sys.stdout``).
    """
    out = stream if stream is not None else sys.stdout

    # No Windows, tenta forçar UTF-8 para símbolos como "✓", "•", "─".
    for candidate in (out, sys.stderr):
        encoder = getattr(candidate, "reconfigure", None)
        if encoder is not None:
            try:
                encoder(encoding="utf-8", errors="replace")
            except Exception:
                pass

    if use_color is None:
        enable_color(_supports_color())
    else:
        enable_color(use_color)


def terminal_width(default: int = 78) -> int:
    """Largura disponível do terminal, com piso e teto razoáveis."""
    try:
        cols = shutil.get_terminal_size(fallback=(default, 24)).columns
    except Exception:
        cols = default
    return max(60, min(cols, 120))


# ---------------------------------------------------------------------------
# Impressão estruturada
# ---------------------------------------------------------------------------

def print_banner(version: str) -> None:
    """Imprime o banner ASCII do JOTTASCAN."""
    print(colorize("JOTTASCAN", "red", "bold"))
    banner = r"""
   _         _         ____
  / \  _  _| |_ ___  |  _ \ ___  ___ ___  _ __
 / _ \| |/ | __/ _ \ | |_) / _ \/ __/ _ \| '_ \
/ ___ \ | (| || (_) ||  _ <  __/ (_| (_) | | | |
/_/   \_\_, |\__\___/ |_| \_\___|\___\___/|_| |_|
        |__/   Automação de Reconhecimento Ético
""".strip("\n")
    # Logotipo ampliado para leitura clara no PowerShell.
    banner = r"""
     ██╗ ██████╗ ████████╗████████╗ █████╗ ███████╗ ██████╗ █████╗ ███╗   ██╗
     ██║██╔═══██╗╚══██╔══╝╚══██╔══╝██╔══██╗██╔════╝██╔════╝██╔══██╗████╗  ██║
     ██║██║   ██║   ██║      ██║   ███████║███████╗██║     ███████║██╔██╗ ██║
██   ██║██║   ██║   ██║      ██║   ██╔══██║╚════██║██║     ██╔══██║██║╚██╗██║
╚█████╔╝╚██████╔╝   ██║      ██║   ██║  ██║███████║╚██████╗██║  ██║██║ ╚████║
 ╚════╝  ╚═════╝    ╚═╝      ╚═╝   ╚═╝  ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
                       Reconhecimento Ético
""".strip("\n")
    print(colorize(banner, "red", "bold"))
    print(colorize(f"  v{version} · uso exclusivo em laboratório/pentest autorizado", "dim"))
    print()


def section(title: str) -> None:
    """Imprime um cabeçalho de seção visualmente separado."""
    width = terminal_width(default=78) - 4
    line = "─" * max(4, width - len(title) - 3)
    print()
    print(colorize(f"▸ {title} ", "bold", "cyan") + colorize(line, "dim"))


def kv(label: str, value: str, *, style: str | None = None) -> None:
    """Imprime ``label: value`` com o rótulo alinhado."""
    padded = f"{label:<22}"
    text = colorize(padded, "dim") + " " + (colorize(value, style) if style else value)
    print(text)


def bullet(text: str, *, style: str | None = None, indent: int = 0) -> None:
    """Imprime um item de lista com marcador."""
    prefix = " " * indent + colorize("• ", "dim")
    print(prefix + (colorize(text, style) if style else text))


def warn(text: str) -> None:
    print(colorize("  ! ", "bold", "yellow") + text)


def error(text: str) -> None:
    print(colorize("  ✗ ", "bold", "red") + text)


def ok(text: str) -> None:
    print(colorize("  ✓ ", "bold", "green") + text)


def info(text: str) -> None:
    print(colorize("  · ", "dim") + text)


def _safe_write(text: str) -> None:
    """Escreve em stdout sem quebrar em consoles com codepage restrita.

    Em Windows com cp1252/cp850, caracteres como o spinner Braille ou "▸"
    podem não ser representáveis; nesse caso substituímos por "?" em vez
    de propagar ``UnicodeEncodeError``.
    """
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        sys.stdout.write(text)
    except UnicodeEncodeError:
        safe = text.encode(encoding, errors="replace").decode(encoding, errors="replace")
        sys.stdout.write(safe)
    try:
        sys.stdout.flush()
    except Exception:
        pass


def is_interactive() -> bool:
    """Indica se stdout é um terminal interativo (TTY)."""
    try:
        return bool(sys.stdout.isatty())
    except Exception:
        return False


def status_line(text: str, *, style: str | None = None) -> None:
    """Escreve uma linha de status que sobrescreve a anterior (spinner).

    Em saídas não interativas (redirecionamento/CI/testes) não escreve nada,
    evitando códigos de controle no log.
    """
    if not is_interactive():
        return
    width = terminal_width(default=78)
    padded = text[: max(0, width - 1)].ljust(width - 1)
    _safe_write("\r" + (colorize(padded, style) if style else padded))


def clear_status_line() -> None:
    """Limpa a linha de status atual."""
    width = terminal_width(default=78)
    _safe_write("\r" + " " * (width - 1) + "\r")


def format_duration(seconds: float) -> str:
    """Formata duração em segundos de forma legível."""
    if seconds < 1:
        return f"{seconds * 1000:.0f} ms"
    if seconds < 60:
        return f"{seconds:.2f} s"
    minutes, rest = divmod(seconds, 60)
    return f"{int(minutes)} min {rest:.0f} s"


class Spinner:
    """Spinner minimalista para operações longas (varredura de portas)."""

    FRAMES = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")

    def __init__(self, text: str) -> None:
        self._text = text
        self._idx = 0
        self._last = 0.0

    def tick(self, extra: str = "") -> None:
        """Atualiza o spinner (throttled para ~10 fps para evitar flicker)."""
        if not is_interactive():
            return
        now = time.monotonic()
        if now - self._last < 0.08:
            return
        self._last = now
        encoding = (getattr(sys.stdout, "encoding", None) or "utf-8").lower()
        if "utf" in encoding:
            frame = self.FRAMES[self._idx % len(self.FRAMES)]
        else:
            # Console com codepage restrita (ex.: cp1252 no Windows): usa ASCII.
            frame = "|" if self._idx % 2 == 0 else "/"
        self._idx += 1
        status_line(f"{frame} {self._text} {extra}".rstrip())


def join_or_dash(items: Iterable[str]) -> str:
    """Junta itens com vírgula ou retorna um traço se vazio."""
    values = [str(i) for i in items]
    return ", ".join(values) if values else "—"
