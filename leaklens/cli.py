"""Typer command-line interface: ``scan``, ``scan-multi``, ``report``, ``dashboard``, ``rules``.

Author/Owner: Lala Maharramli (Team Lead / Core Architect)
"""

from __future__ import annotations

import typer
from rich.console import Console

from leaklens import __version__

app = typer.Typer(
    name="leaklens",
    help="LeakLens: Git-history secret detection and exposure prioritization.",
    no_args_is_help=True,
    add_completion=False,
)
rules_app = typer.Typer(help="Inspect the detection rule library.", no_args_is_help=True)
app.add_typer(rules_app, name="rules")

console = Console(stderr=False)

EXIT_OK = 0
EXIT_POLICY_VIOLATION = 1
EXIT_ERROR = 2


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"leaklens {__version__}")
        raise typer.Exit(EXIT_OK)


@app.callback()
def main(
    version: bool = typer.Option(
        False, "--version", callback=_version_callback, is_eager=True, help="Show version."
    ),
) -> None:
    """LeakLens command group."""


@app.command()
def scan(target: str = typer.Argument(..., help="Path or git URL to scan.")) -> None:
    """Scan a repository's full Git history for secrets (implemented in M2-M5)."""
    console.print(f"[yellow]scan of {target}: not implemented yet[/yellow]")
    raise typer.Exit(EXIT_ERROR)


@rules_app.command("list")
def rules_list() -> None:
    """List all detection rules (implemented in M2)."""
    console.print("[yellow]rules list: not implemented yet[/yellow]")
