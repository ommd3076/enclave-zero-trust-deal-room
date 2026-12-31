"""Formula-safe CSV export renderer for ENCLAVE audit ledger."""

from __future__ import annotations

import csv
import io
from typing import Iterable, Sequence

DANGEROUS = ("=", "+", "-", "@", "\t", "\r")


def _escape(cell: object) -> str:
    text = "" if cell is None else str(cell)
    return "'" + text if text and text[0] in DANGEROUS else text


def render_safe_csv(headers: Sequence[str], rows: Iterable[Sequence[object]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(headers)
    for row in rows:
        writer.writerow([_escape(c) for c in row])
    return buf.getvalue()
