"""
Render one report block into a plain, format-neutral dict (``RenderedBlock``).

Writers (``writers.py``) turn the list of rendered blocks into HTML, CSV, JSON or Excel. Rendering never
writes to the database. Any exception raised here is caught per block by ``services.build_document``.
"""
from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field

from django.utils.translation import gettext as _

from dojo.pro.reporting import charts, registry, svg
from dojo.pro.reporting.constants import (
    MAX_DETAIL_ITEMS,
    MAX_IMAGE_BYTES,
    MAX_TABLE_ROWS,
    PLACEHOLDER_ATTRIBUTES,
    PREVIEW_DETAIL_ITEMS,
    PREVIEW_TABLE_ROWS,
    BlockType,
    StockType,
    Variable,
)

PLACEHOLDER = re.compile(r"\{\{\s*([a-z_]+)\.([a-z_]+)\s*\}\}")
IMAGE_TYPES = {b"\x89PNG": "image/png", b"\xff\xd8\xff": "image/jpeg", b"GIF8": "image/gif", b"RIFF": "image/webp"}


@dataclass
class RenderedBlock:
    id: int
    name: str
    block_type: str
    header: str = ""
    kind: str = ""                 # table, detail, chart, cover_page, table_of_contents, page_break, text, image
    columns: list = field(default_factory=list)       # [(key, label, kind)]
    rows: list = field(default_factory=list)          # table: [[value, ...]]
    items: list = field(default_factory=list)         # detail: [{"title": str, "fields": [(label, kind, value)]}]
    total: int = 0
    truncated: bool = False
    chart: object = None
    chart_svg: dict | None = None
    text: str = ""
    title: str = ""
    subtitle: str = ""
    image: str = ""                # data: URI
    model_label: str = ""


def placeholder_variables(text):
    """Variables a text refers to, e.g. {{asset.name}} -> {"asset"}."""
    return {name for name, attr in PLACEHOLDER.findall(text or "") if name in Variable.values}


def fill_placeholders(text, scope):
    """Replace {{organization.name}}-style placeholders with the report's scope values (unknown -> empty)."""
    def replace(match):
        name, attr = match.groups()
        if name not in Variable.values or attr not in PLACEHOLDER_ATTRIBUTES[Variable(name)]:
            return ""
        obj = scope.object_for(name) if scope else None
        if obj is None:
            return ""
        value = getattr(obj, attr, "")
        return "" if value is None else str(value)
    return PLACEHOLDER.sub(replace, text or "")


def image_data_uri(file_field):
    """Inline a stored image as a data: URI (empty when missing, too large or not an image)."""
    if not file_field:
        return ""
    try:
        with file_field.open("rb") as handle:
            data = handle.read(MAX_IMAGE_BYTES + 1)
    except (OSError, ValueError):
        return ""
    if len(data) > MAX_IMAGE_BYTES:
        return ""
    mime = next((m for magic, m in IMAGE_TYPES.items() if data.startswith(magic)), None)
    if mime is None:
        return ""
    return f"data:{mime};base64,{base64.b64encode(data).decode('ascii')}"


def _queryset(block, model_spec, ctx, columns):
    qs = registry.base_queryset(model_spec.key, ctx.user)
    annotations = {spec.key: spec.annotation(ctx.user) for spec in columns if spec.annotation is not None}
    filter_specs = []
    for entry in block.filters or []:
        spec = model_spec.get(entry.get("field"))
        if spec is None or not spec.filterable:
            msg = _("unknown filter field %(field)s") % {"field": entry.get("field")}
            raise ValueError(msg)
        filter_specs.append((spec, entry))
        if spec.annotation is not None:
            annotations.setdefault(spec.key, spec.annotation(ctx.user))
    order_key = (block.config or {}).get("ordering")
    order_spec = model_spec.get(order_key) if order_key else None
    if order_spec is not None and order_spec.annotation is not None:
        annotations.setdefault(order_spec.key, order_spec.annotation(ctx.user))
    if annotations:
        qs = qs.annotate(**annotations)
    for variable in block.variables or []:
        path = model_spec.variable_paths.get(variable)
        if path is None:
            continue
        value = ctx.scope.value(variable) if ctx.scope else None
        if value is None:
            return qs.none()
        qs = qs.filter(**{path: value})
    for spec, entry in filter_specs:
        value = registry.coerce_value(spec, entry.get("op"), entry.get("value"))
        qs = qs.filter(registry.filter_q(spec, entry.get("op"), value, ctx.today))
    ordering = order_spec.order_path if order_spec is not None and order_spec.orderable else model_spec.default_order
    descending = (block.config or {}).get("direction") == "desc"
    if ordering.startswith("-"):
        ordering = ordering[1:]
        descending = not descending
    return qs.order_by(("-" if descending else "") + ordering, ("-" if descending else "") + "id")


def _columns(block, model_spec, *, detail):
    keys = (block.config or {}).get("fields") or []
    columns = []
    for key in keys:
        spec = model_spec.get(key)
        if spec is None or (spec.detail_only and not detail):
            msg = _("unknown field %(field)s") % {"field": key}
            raise ValueError(msg)
        columns.append(spec)
    if not columns:
        raise ValueError(_("no fields are selected"))
    return columns


def _rows(qs, model_spec, columns, limit, today, *, extra_paths=()):
    paths = []
    for spec in columns:
        if spec.compute is not None:
            paths.extend(spec.requires)
        else:
            paths.append(spec.value_path)
    paths.extend(extra_paths)
    paths = list(dict.fromkeys(paths))
    total = qs.count()
    records = list(qs.values(*paths)[:limit])
    rows = [(record, [spec.compute(record, today) if spec.compute is not None else record.get(spec.value_path)
                      for spec in columns]) for record in records]
    return rows, total


def _model_spec(block):
    key = (block.config or {}).get("model", "")
    if key not in registry.MODELS:
        msg = _("unknown model %(model)s") % {"model": key}
        raise ValueError(msg)
    return registry.MODELS[key]


def render_tabular(block, ctx):
    model_spec = _model_spec(block)
    columns = _columns(block, model_spec, detail=False)
    qs = _queryset(block, model_spec, ctx, columns)
    limit = PREVIEW_TABLE_ROWS if ctx.preview else MAX_TABLE_ROWS
    rows, total = _rows(qs, model_spec, columns, limit, ctx.today)
    return RenderedBlock(id=block.id, name=block.name, block_type=block.block_type,
                         header=fill_placeholders(block.header, ctx.scope), kind="table",
                         columns=[(s.key, str(s.label), s.kind) for s in columns], rows=[r for _rec, r in rows],
                         total=total, truncated=total > len(rows), model_label=str(model_spec.plural))


def render_detail(block, ctx):
    model_spec = _model_spec(block)
    columns = _columns(block, model_spec, detail=True)
    title_spec = model_spec.get(model_spec.title_field)
    qs = _queryset(block, model_spec, ctx, columns)
    limit = PREVIEW_DETAIL_ITEMS if ctx.preview else MAX_DETAIL_ITEMS
    rows, total = _rows(qs, model_spec, columns, limit, ctx.today, extra_paths=(title_spec.value_path, "id"))
    items = []
    for record, row in rows:
        title = record.get(title_spec.value_path) or f"{model_spec.label} {record.get('id')}"
        items.append({"title": str(title), "id": record.get("id"),
                      "fields": [(str(spec.label), spec.kind, value) for spec, value in zip(columns, row, strict=True)]})
    return RenderedBlock(id=block.id, name=block.name, block_type=block.block_type,
                         header=fill_placeholders(block.header, ctx.scope), kind="detail",
                         columns=[(s.key, str(s.label), s.kind) for s in columns], items=items,
                         total=total, truncated=total > len(items), model_label=str(model_spec.plural))


def render_chart(block, ctx):
    config = block.config or {}
    spec = charts.CHARTS.get(config.get("chart_key", ""))
    if spec is None:
        msg = _("unknown chart %(chart)s") % {"chart": config.get("chart_key")}
        raise ValueError(msg)
    chart_ctx = charts.ChartContext(ctx.user, block.variables or [], ctx.scope, config.get("date_range"),
                                    ctx.today, risk_available=ctx.risk_available)
    data = spec.build(chart_ctx)
    return RenderedBlock(id=block.id, name=block.name, block_type=block.block_type,
                         header=fill_placeholders(block.header, ctx.scope), title=str(spec.label), kind="chart",
                         chart=data, chart_svg=svg.layout(data))


def render_stock(block, ctx):
    config = block.config or {}
    stock_type = config.get("stock_type")
    rendered = RenderedBlock(id=block.id, name=block.name, block_type=block.block_type,
                             header=fill_placeholders(block.header, ctx.scope))
    if stock_type == StockType.COVER_PAGE:
        rendered.kind = "cover_page"
        rendered.title = fill_placeholders(config.get("title", ""), ctx.scope)
        rendered.subtitle = fill_placeholders(config.get("subtitle", ""), ctx.scope)
        rendered.image = image_data_uri(block.image)
    elif stock_type == StockType.TABLE_OF_CONTENTS:
        rendered.kind = "table_of_contents"
    elif stock_type == StockType.PAGE_BREAK:
        rendered.kind = "page_break"
    elif stock_type == StockType.TEXT_BLOCK:
        rendered.kind = "text"
        rendered.text = fill_placeholders(config.get("text_content", ""), ctx.scope)
    elif stock_type == StockType.IMAGE:
        rendered.kind = "image"
        rendered.image = image_data_uri(block.image)
        rendered.title = fill_placeholders(config.get("title", ""), ctx.scope)
        if not rendered.image:
            raise ValueError(_("the image is missing or is not a PNG, JPEG, GIF or WebP file under 1 MB"))
    else:
        msg = _("unknown stock type %(type)s") % {"type": stock_type}
        raise ValueError(msg)
    return rendered


RENDERERS = {
    BlockType.TABULAR: render_tabular,
    BlockType.DETAIL: render_detail,
    BlockType.CHART: render_chart,
    BlockType.STOCK: render_stock,
}


def render_block(block, ctx):
    renderer = RENDERERS.get(block.block_type)
    if renderer is None:
        msg = _("unknown block type %(type)s") % {"type": block.block_type}
        raise ValueError(msg)
    return renderer(block, ctx)
