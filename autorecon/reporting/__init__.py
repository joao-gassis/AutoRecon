"""Geração de relatórios do AutoRecon."""

from .markdown_report import (
    render_markdown,
    write_report,
    default_report_filename,
    summarize_findings,
)

__all__ = [
    "render_markdown",
    "write_report",
    "default_report_filename",
    "summarize_findings",
]
