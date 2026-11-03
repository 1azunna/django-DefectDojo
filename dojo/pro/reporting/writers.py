"""
Turn a rendered ``services.Document`` into bytes: HTML (and its print-ready PDF variant), CSV, JSON or Excel.

* HTML is a self-contained document (inline CSS, inline SVG charts, images as data URIs, no JavaScript).
* PDF: no PDF library is installed in this edition, so the PDF output is the same HTML with print styles;
  the browser's Print > Save as PDF produces the PDF (see constants.PDF_HELP).
* CSV, JSON and Excel carry the data blocks (tables, detail items, chart series); stock blocks that are pure
  layout (cover page, table of contents, page break, image) are omitted, text blocks are kept in JSON.
* Spreadsheet cells never become formulas: CSV values starting with = + - @ are prefixed with a quote
  (OWASP CSV injection guidance) and Excel cells are always written as typed values or literal strings.
"""
from __future__ import annotations

import csv
import datetime
import io
import json
import re
from decimal import Decimal

from django.template.loader import render_to_string
from django.utils import timezone
from django.utils.formats import date_format

from dojo.pro.reporting.constants import DEFAULT_COLORS, DEFAULT_FONT_SIZE, PDF_HELP, OutputFormat
from dojo.pro.reporting.registry import BOOL, DATE, DATETIME, FLOAT

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
SHEET_INVALID = re.compile(r"[\[\]\:\*\?\/\\]")


def display(value, kind):
    """Human formatting for HTML (dates localised, booleans Yes/No, None empty)."""
    if value is None or (isinstance(value, str) and not value):
        return ""
    if kind == BOOL:
        return "Yes" if value else "No"
    if kind == DATETIME and isinstance(value, datetime.datetime):
        return date_format(timezone.localtime(value) if timezone.is_aware(value) else value, "DATETIME_FORMAT")
    if kind == DATE and isinstance(value, datetime.date):
        return date_format(value, "DATE_FORMAT")
    if kind == FLOAT and isinstance(value, (float, Decimal)):
        return f"{float(value):,.4f}".rstrip("0").rstrip(".")
    return str(value)


def plain(value):
    """Machine formatting for CSV / JSON (ISO dates, numbers as numbers)."""
    if isinstance(value, datetime.datetime):
        return value.isoformat()
    if isinstance(value, datetime.date):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    return value


def _safe_cell(value):
    if isinstance(value, str) and value.startswith(FORMULA_PREFIXES):
        return "'" + value
    return value


def _theme(document):
    theme = document.theme
    colors = {key: getattr(theme, key, None) or default for key, default in DEFAULT_COLORS.items()}
    return {
        **colors,
        "base_font_size": getattr(theme, "base_font_size", None) or DEFAULT_FONT_SIZE,
        "footer_text": getattr(theme, "footer_text", "") if theme else "",
        "show_page_numbers": getattr(theme, "show_page_numbers", True) if theme else True,
        "header_image": _image(theme, "header_image"),
        "footer_image": _image(theme, "footer_image"),
    }


def _image(theme, attr):
    from dojo.pro.reporting.blocks import image_data_uri  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return image_data_uri(getattr(theme, attr, None)) if theme else ""


def _html_blocks(document):
    out = []
    for index, block in enumerate(document.blocks):
        entry = {"block": block, "anchor": f"block-{index}"}
        if block.kind == "table":
            entry["rows"] = [[{"text": display(v, kind), "kind": kind, "raw": v}
                              for v, (_k, _label, kind) in zip(row, block.columns, strict=True)] for row in block.rows]
        elif block.kind == "detail":
            entry["items"] = [{"title": item["title"], "id": item["id"],
                               "fields": [{"label": label, "kind": kind, "text": display(value, kind), "raw": value}
                                          for label, kind, value in item["fields"]]} for item in block.items]
        elif block.kind == "chart" and block.chart is not None:
            columns, rows = block.chart.table()
            entry["chart_columns"] = columns
            entry["chart_rows"] = rows
        out.append(entry)
    return out


def write_html(document, *, print_ready=False):
    context = {
        "document": document,
        "theme": _theme(document),
        "blocks": _html_blocks(document),
        "toc": document.toc,
        "print_ready": print_ready,
        "pdf_help": PDF_HELP,
    }
    return render_to_string("pro/reporting/output/report.html", context)


def _tables(document):
    """(title, columns, rows) for every data block, in document order."""
    for block in document.blocks:
        title = block.header or block.title or block.name
        if block.kind == "table":
            if block.unavailable:
                yield title, ["Note"], [[str(block.unavailable)]]
            else:
                yield title, [label for _k, label, _kind in block.columns], block.rows
        elif block.kind == "detail":
            if block.unavailable:
                yield title, ["Note"], [[str(block.unavailable)]]
            else:
                columns = [label for _k, label, _kind in block.columns]
                yield title, columns, [[value for _label, _kind, value in item["fields"]] for item in block.items]
        elif block.kind == "chart" and block.chart is not None:
            if block.chart.unavailable:
                yield title, ["Note"], [[str(block.chart.unavailable)]]
            else:
                columns, rows = block.chart.table()
                yield title, columns, rows
        elif block.kind == "chart" and block.columns:
            # a chart without ChartData (the treemap) carries its own table
            yield title, [label for _k, label, _kind in block.columns], block.rows
        elif block.kind == "number":
            if block.unavailable:
                yield title, ["Note"], [[str(block.unavailable)]]
            else:
                unit = f" ({block.unit})" if block.unit else ""
                yield title, [f"Value{unit}"], [[block.value]]


def write_csv(document):
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    first = True
    for title, columns, rows in _tables(document):
        if not first:
            writer.writerow([])
        first = False
        writer.writerow([_safe_cell(title)])
        writer.writerow([_safe_cell(c) for c in columns])
        for row in rows:
            writer.writerow([_safe_cell(plain(v)) if v is not None else "" for v in row])
    return buffer.getvalue().encode("utf-8-sig")


def write_json(document):
    scope = document.scope
    payload = {
        "report": {
            "name": document.name,
            "template": document.template_name,
            "generated_at": document.generated_at.isoformat(),
            "requested_by": document.requested_by,
            "scope": {"type": scope.variable, "id": scope.value(scope.variable), "label": scope.label}
            if scope and scope.variable else None,
        },
        "blocks": [],
    }
    for block in document.blocks:
        entry = {"id": block.id, "name": block.name, "block_type": block.block_type, "header": block.header,
                 "kind": block.kind}
        if block.kind == "table":
            entry["columns"] = [{"key": k, "label": label} for k, label, _kind in block.columns]
            entry["rows"] = [{k: plain(v) for (k, _l, _kind), v in zip(block.columns, row, strict=True)}
                             for row in block.rows]
            entry["total"] = block.total
            entry["truncated"] = block.truncated
            if block.unavailable:
                entry["unavailable"] = str(block.unavailable)
        elif block.kind == "detail":
            keys = [k for k, _l, _kind in block.columns]
            entry["columns"] = [{"key": k, "label": label} for k, label, _kind in block.columns]
            entry["items"] = [{k: plain(v) for k, (_label, _kind, v) in zip(keys, item["fields"], strict=True)}
                              for item in block.items]
            entry["total"] = block.total
            entry["truncated"] = block.truncated
            if block.unavailable:
                entry["unavailable"] = str(block.unavailable)
        elif block.kind == "number":
            entry["title"] = block.title
            if block.unavailable:
                entry["unavailable"] = str(block.unavailable)
            else:
                entry["value"] = block.value
                entry["unit"] = block.unit
        elif block.kind == "chart":
            chart = block.chart
            entry["title"] = block.title
            if block.unavailable:
                entry["unavailable"] = str(block.unavailable)
            elif chart is not None:
                if chart.unavailable:
                    entry["unavailable"] = str(chart.unavailable)
                else:
                    entry["categories"] = [plain(c) for c in chart.categories]
                    entry["series"] = [{"name": s.name, "values": s.values} for s in chart.series]
                    entry["unit"] = chart.unit
            elif block.columns:
                entry["columns"] = [{"key": k, "label": label} for k, label, _kind in block.columns]
                entry["rows"] = [{k: plain(v) for (k, _l, _kind), v in zip(block.columns, row, strict=True)}
                                 for row in block.rows]
        elif block.kind == "text":
            entry["text"] = block.text
        elif block.kind == "cover_page":
            entry["title"] = block.title
            entry["subtitle"] = block.subtitle
        else:
            continue
        payload["blocks"].append(entry)
    return json.dumps(payload, indent=2, default=str).encode("utf-8")


def _sheet_title(title, used):
    base = SHEET_INVALID.sub(" ", str(title)).strip()[:28] or "Sheet"
    candidate = base
    n = 2
    while candidate.lower() in used:
        candidate = f"{base[:25]} ({n})"
        n += 1
    used.add(candidate.lower())
    return candidate


def _xlsx_value(value):
    """Excel-native values: numbers, booleans, naive local datetimes and dates; anything else as text."""
    if isinstance(value, datetime.datetime):
        return timezone.localtime(value).replace(tzinfo=None) if timezone.is_aware(value) else value
    if isinstance(value, datetime.date | bool | int | float | str) or value is None:
        return value
    if isinstance(value, Decimal):
        return float(value)
    return str(value)


def write_xlsx(document):
    from openpyxl import Workbook  # noqa: PLC0415 -- lazy import, only needed for Excel output
    from openpyxl.cell import WriteOnlyCell  # noqa: PLC0415 -- lazy import, only needed for Excel output
    from openpyxl.styles import Font  # noqa: PLC0415 -- lazy import, only needed for Excel output

    workbook = Workbook(write_only=True)
    bold = Font(bold=True)

    def cells(sheet, values, *, header=False):
        row = []
        for raw in values:
            cell = WriteOnlyCell(sheet, value=None)
            value = _xlsx_value(raw)
            cell.value = value
            if isinstance(value, str):
                cell.data_type = "s"  # literal text, never a formula
            if header:
                cell.font = bold
            row.append(cell)
        return row

    used = set()
    summary = workbook.create_sheet(_sheet_title("Report", used))
    scope = document.scope
    for label, value in (("Report", document.name), ("Template", document.template_name),
                         ("Scope", scope.label if scope else ""),
                         ("Generated At", document.generated_at.isoformat()),
                         ("Requested By", document.requested_by)):
        summary.append(cells(summary, [label, value]))
    for title, columns, rows in _tables(document):
        sheet = workbook.create_sheet(_sheet_title(title, used))
        sheet.append(cells(sheet, columns, header=True))
        for row in rows:
            sheet.append(cells(sheet, row))
    buffer = io.BytesIO()
    workbook.save(buffer)
    return buffer.getvalue()


def write(document, file_format):
    if file_format == OutputFormat.HTML:
        return write_html(document).encode("utf-8")
    if file_format == OutputFormat.PDF:
        return write_html(document, print_ready=True).encode("utf-8")
    if file_format == OutputFormat.CSV:
        return write_csv(document)
    if file_format == OutputFormat.JSON:
        return write_json(document)
    if file_format == OutputFormat.XLSX:
        return write_xlsx(document)
    raise ValueError(file_format)
