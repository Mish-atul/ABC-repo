"""Server-side paging, stable sorting, text search and safe CSV."""

import csv
import io
from collections.abc import Iterable, Mapping
from typing import Any

from fastapi import Query
from sqlalchemy import ColumnElement, Select, func, or_, select
from sqlalchemy.orm import Session

from .deps import ApiError

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


class Paging:
    def __init__(
        self,
        page: int = Query(1, ge=1, le=100_000),
        page_size: int = Query(50, ge=1, le=200),
        sort: str = Query("", max_length=40),
        q: str = Query("", max_length=200),
    ) -> None:
        self.page, self.page_size, self.sort, self.q = page, page_size, sort, q.strip()


def matches(q: str, *columns: Any) -> ColumnElement[bool]:
    """Case-insensitive substring search with % and _ treated literally."""
    escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return or_(*(c.ilike(f"%{escaped}%", escape="\\") for c in columns))


def ordered(
    stmt: Select[Any], sort: str, allowed: Mapping[str, Any], default: str, tiebreak: Any
) -> Select[Any]:
    sort = sort or default
    column = allowed.get(sort.lstrip("-"))
    if column is None:
        raise ApiError(422, "INVALID_SORT", f"Sort by one of: {', '.join(allowed)}")
    # The tiebreak keeps rows from moving between pages when the sort value is equal.
    return stmt.order_by(column.desc() if sort.startswith("-") else column.asc(), tiebreak)


def paginate(
    db: Session, stmt: Select[Any], paging: Paging, allowed: Mapping[str, Any], default: str, tiebreak: Any
) -> tuple[list[Any], int]:
    total = db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery())) or 0
    page = ordered(stmt, paging.sort, allowed, default, tiebreak)
    rows = db.scalars(page.limit(paging.page_size).offset((paging.page - 1) * paging.page_size)).all()
    return list(rows), total


def to_csv(header: list[str], rows: Iterable[Iterable[Any]]) -> str:
    """Spreadsheet programs execute cells that begin with = + - @, so those are prefixed with a quote."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(header)
    for row in rows:
        cells = ["" if v is None else str(v) for v in row]
        writer.writerow("'" + c if c.startswith(FORMULA_PREFIXES) else c for c in cells)
    return buffer.getvalue()
