"""Small, dependency-free helpers for consistent terminal summaries."""

import sys
import textwrap
from pathlib import Path


def title(text):
    print(f"\n{text}\n{'=' * len(text)}", flush=True)


def section(text):
    print(f"\n{text}")


def table(headers, rows):
    rows = [[str(value) for value in row] for row in rows]
    widths = [max([len(str(label))] + [len(row[i]) for row in rows])
              for i, label in enumerate(headers)]
    for row in [list(headers), *rows]:
        print("  " + "  ".join(str(value).ljust(width)
                                for value, width in zip(row, widths)).rstrip())


def note(text, label="NOTE", stream=None):
    prefix = f"[{label}] "
    print(textwrap.fill(str(text), width=88, initial_indent=prefix,
                        subsequent_indent=" " * len(prefix)), file=stream)


def error(stage, exception):
    note(f"{stage}: {exception}", label="ERROR", stream=sys.stderr)


def files(paths):
    section("Files written")
    for path in paths:
        print(f"  {Path(path).as_posix()}")
