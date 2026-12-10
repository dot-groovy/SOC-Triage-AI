from pathlib import Path

import typer
from rich.console import Console
from rich.markdown import Markdown

from .pipeline import analyse
from .report import save_markdown, to_markdown


def main(
    text: str | None = typer.Argument(None, help="Alert, log or IOC"),
    file: Path | None = typer.Option(None, "--file", "-f", help="Read the input from a file"),
    save: bool = typer.Option(False, "--save", help="Save the report to reports/"),
):
    if file:
        text = file.read_text(encoding="utf-8")
    if not text:
        raise typer.BadParameter("Provide a text or use --file.")

    console = Console()
    with console.status("Enriching and analysing..."):
        report, enrichment, detections = analyse(text)
    md = to_markdown(report, enrichment, detections)
    console.print(Markdown(md))

    if save:
        console.print(f"Report saved to {save_markdown(md)}")


if __name__ == "__main__":
    typer.run(main)
