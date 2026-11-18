import json
import re
from email.utils import getaddresses

from django import forms
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.validators import validate_email
from django.utils.timezone import now as tz_now
from django.utils.translation import gettext_lazy as _

from dojo.authorization.roles_permissions import Permissions
from dojo.engagement.models import ENGAGEMENT_STATUS_CHOICES
from dojo.models import Test_Type
from dojo.pro.reporting import charts, registry
from dojo.pro.reporting.constants import (
    DATE_RANGES,
    DEFAULT_FEED_DAYS,
    ENGAGEMENT_TYPES,
    MAX_EXPORT_DAYS,
    MAX_FEED_DAYS_AFTER,
    MAX_FEED_DAYS_BEFORE,
    MAX_FILTERS,
    MAX_IMAGE_BYTES,
    MAX_SCHEDULE_RECIPIENTS,
    MAX_TEMPLATE_BLOCKS,
    REPORT_WIDGET_TYPES,
    UNASSIGNED_LEAD,
    WEEKDAYS,
    BlockType,
    Cadence,
    OutputFormat,
    StockType,
    Variable,
)
from dojo.pro.reporting.models import ReportBlock, ReportTemplate, ReportTheme
from dojo.user.queries import get_authorized_users

IMAGE_FORMATS = {"PNG", "JPEG", "GIF", "WEBP"}
COLOR_FIELDS = ("primary_color", "secondary_color", "accent_color", "text_color", "background_color")
VARIABLE_HELP = {
    Variable.ORGANIZATION: _("The Report's Organization {{organization.id}}"),
    Variable.ASSET: _("The Report's Asset {{asset.id}}"),
    Variable.ENGAGEMENT: _("The Report's Engagement {{engagement.id}}"),
    Variable.TEST: _("The Report's Test {{test.id}}"),
}


def validate_image(upload):
    if upload is None:
        return
    if upload.size > MAX_IMAGE_BYTES:
        raise ValidationError(_("Images must be 1 MB or smaller."))
    from PIL import Image, UnidentifiedImageError  # noqa: PLC0415 -- lazy import, only needed for uploads
    try:
        upload.seek(0)
        with Image.open(upload) as image:
            image_format = image.format
            image.verify()
    except (UnidentifiedImageError, OSError, SyntaxError, ValueError) as exc:
        raise ValidationError(_("Upload a PNG, JPEG, GIF or WebP image.")) from exc
    finally:
        upload.seek(0)
    if image_format not in IMAGE_FORMATS:
        raise ValidationError(_("Upload a PNG, JPEG, GIF or WebP image."))


class ReportThemeForm(forms.ModelForm):
    remove_header_image = forms.BooleanField(required=False, label=_("Remove the header image"))
    remove_footer_image = forms.BooleanField(required=False, label=_("Remove the footer image"))

    class Meta:
        model = ReportTheme
        fields = ("name", *COLOR_FIELDS, "base_font_size", "header_image", "footer_image", "footer_text",
                  "show_page_numbers")
        widgets = {key: forms.TextInput(attrs={"pattern": "#[0-9a-fA-F]{6}", "maxlength": 7, "class": "dd-input",
                                               "data-color-text": key})
                   for key in COLOR_FIELDS} | {
            "name": forms.TextInput(attrs={"class": "dd-input"}),
            "base_font_size": forms.NumberInput(attrs={"class": "dd-input", "min": 8, "max": 16}),
            "header_image": forms.FileInput(attrs={"accept": "image/png,image/jpeg,image/gif,image/webp"}),
            "footer_image": forms.FileInput(attrs={"accept": "image/png,image/jpeg,image/gif,image/webp"}),
            "footer_text": forms.TextInput(attrs={"class": "dd-input"}),
            "show_page_numbers": forms.CheckboxInput(attrs={"class": "dd-checkbox"}),
        }
        help_texts = {
            "name": _("A name for this theme."),
            "base_font_size": _("Body text size in pixels (8 to 16)."),
            "header_image": _("Shown at the top of HTML and PDF reports (PNG, JPEG, GIF or WebP, up to 1 MB)."),
            "footer_image": _("Shown at the end of HTML and PDF reports (PNG, JPEG, GIF or WebP, up to 1 MB)."),
            "footer_text": _("Printed at the bottom of every page of PDF output."),
            "show_page_numbers": _("Print page numbers at the bottom of every page of PDF output."),
        }

    def clean_header_image(self):
        image = self.cleaned_data.get("header_image")
        if image and hasattr(image, "content_type"):
            validate_image(image)
        return image

    def clean_footer_image(self):
        image = self.cleaned_data.get("footer_image")
        if image and hasattr(image, "content_type"):
            validate_image(image)
        return image

    def clean(self):
        cleaned = super().clean()
        for key in COLOR_FIELDS:
            if cleaned.get(key):
                cleaned[key] = cleaned[key].lower()
        return cleaned

    def save(self, commit=True):  # noqa: FBT002 -- Django's ModelForm signature
        theme = super().save(commit=False)
        for attr in ("header_image", "footer_image"):
            if self.cleaned_data.get(f"remove_{attr}") and not self.files.get(attr):
                getattr(theme, attr).delete(save=False)
                setattr(theme, attr, "")
        if commit:
            theme.save()
        return theme


class ReportBlockForm(forms.ModelForm):
    model_choice = forms.ChoiceField(label=_("Model"), choices=registry.MODEL_CHOICES, required=False, initial="finding",
                              widget=forms.Select(attrs={"class": "dd-select", "data-block-model": ""}),
                              help_text=_("What each row (tabular) or entry (detail) of the block is."))
    field_keys = forms.MultipleChoiceField(
        label=_("Fields"), required=False,
        choices=sorted({(f.key, f.label) for spec in registry.MODELS.values() for f in spec.fields}),
        widget=forms.SelectMultiple(attrs={"class": "dd-select", "size": 10, "data-block-fields": ""}),
        help_text=_("Columns of the table, or the fields of each entry, in the order selected."))
    ordering = forms.ChoiceField(
        label=_("Order By"), required=False,
        choices=[("", _("Select Field to Order By")), *sorted(
            {(f.key, f.label) for spec in registry.MODELS.values() for f in spec.fields if f.orderable})],
        widget=forms.Select(attrs={"class": "dd-select", "data-block-ordering": ""}))
    direction = forms.ChoiceField(label=_("Order Direction"), required=False,
                                  choices=(("asc", _("Ascending")), ("desc", _("Descending"))), initial="asc",
                                  widget=forms.Select(attrs={"class": "dd-select"}))
    variables = forms.MultipleChoiceField(
        label=_("Variable Filters"), required=False,
        choices=[(v.value, f"{v.label}: {VARIABLE_HELP[v]}") for v in Variable],
        widget=forms.CheckboxSelectMultiple(attrs={"class": "dd-checkbox", "data-block-variable": ""}),
        help_text=_("Limit the block to the object the report is generated for. A template that uses a variable "
                    "asks for that object when a report is generated."))
    chart_key = forms.ChoiceField(label=_("Chart"), required=False,
                                  choices=[("", _("Select a Chart")), *charts.CHART_CHOICES],
                                  widget=forms.Select(attrs={"class": "dd-select"}))
    date_range = forms.TypedChoiceField(label=_("Date Range"), required=False, coerce=int, empty_value=None,
                                        choices=[("" if d is None else d, label) for d, label in DATE_RANGES],
                                        widget=forms.Select(attrs={"class": "dd-select"}),
                                        help_text=_("Only findings found (or mitigated, for remediation charts) "
                                                    "within this period are charted."))
    stock_type = forms.ChoiceField(label=_("Stock Type"), required=False,
                                   choices=[("", _("Select a Stock Type")), *StockType.choices],
                                   widget=forms.Select(attrs={"class": "dd-select", "data-block-stock": ""}))
    widget_type = forms.ChoiceField(
        label=_("Widget"), required=False,
        choices=[("", _("Select a Widget")), *[(k, str(info["label"])) for k, info in REPORT_WIDGET_TYPES.items()]],
        widget=forms.Select(attrs={"class": "dd-select", "data-block-widget": ""}))
    widget_config = forms.CharField(required=False, widget=forms.HiddenInput(attrs={"data-block-widget-config": ""}))
    title = forms.CharField(label=_("Title"), required=False, max_length=300,
                            widget=forms.TextInput(attrs={"class": "dd-input"}),
                            help_text=_("Cover page title or image caption. May use {{asset.name}}-style variables."))
    subtitle = forms.CharField(label=_("Subtitle"), required=False, max_length=500,
                               widget=forms.Textarea(attrs={"class": "dd-input", "rows": 2}))
    text_content = forms.CharField(label=_("Text Content"), required=False, max_length=20000,
                                   widget=forms.Textarea(attrs={"class": "dd-input", "rows": 8}),
                                   help_text=_("Plain text. Variables such as {{asset.name}} or {{organization.name}} "
                                               "are replaced with the report's object."))
    remove_image = forms.BooleanField(required=False, label=_("Remove the image"))

    class Meta:
        model = ReportBlock
        fields = ("name", "block_type", "header", "description", "image")
        widgets = {
            "name": forms.TextInput(attrs={"class": "dd-input"}),
            "block_type": forms.Select(attrs={"class": "dd-select", "data-block-type": ""}),
            "header": forms.TextInput(attrs={"class": "dd-input"}),
            "description": forms.Textarea(attrs={"class": "dd-input", "rows": 3}),
            "image": forms.FileInput(attrs={"accept": "image/png,image/jpeg,image/gif,image/webp"}),
        }
        help_texts = {
            "name": _("A name for this block, shown in template editors."),
            "block_type": _("Tabular: a table of records. Detail: one entry per record with long fields. "
                            "Chart: an aggregate chart. Stock: cover page, table of contents, text, image or page "
                            "break."),
            "header": _("The heading printed above the block in the report (also listed in the table of contents). "
                        "May use {{asset.name}}-style variables."),
            "description": _("Notes for template authors; not printed."),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["block_type"].choices = list(BlockType.choices)
        self.filter_rows = []
        config = self.instance.config or {}
        if self.instance.pk and not self.is_bound:
            for key in ("ordering", "direction", "chart_key", "date_range", "stock_type", "title",
                        "subtitle", "text_content"):
                if key in config:
                    self.initial[key] = config[key]
            self.initial["model_choice"] = config.get("model", "finding")
            self.initial["field_keys"] = config.get("fields", [])
            self.initial["variables"] = self.instance.variables or []
            self.filter_rows = list(self.instance.filters or [])
            if self.instance.block_type == BlockType.WIDGET or "widget_type" in config:
                self.initial["widget_type"] = config.get("widget_type", "")
                self.initial["widget_config"] = json.dumps(config.get("config", {}))
        elif self.is_bound:
            fields = self.data.getlist("filter_field") if hasattr(self.data, "getlist") else []
            ops = self.data.getlist("filter_op") if hasattr(self.data, "getlist") else []
            values = self.data.getlist("filter_value") if hasattr(self.data, "getlist") else []
            self.filter_rows = [{"field": f, "op": o, "value": v}
                                for f, o, v in zip(fields, ops, values, strict=False) if f]
        # keep the selected order of fields (a multi-select posts them in option order otherwise)
        if self.is_bound and hasattr(self.data, "get") and self.data.get("fields_order"):
            self.fields_order = [k for k in self.data.get("fields_order", "").split(",") if k]
        else:
            self.fields_order = None

    def clean_image(self):
        image = self.cleaned_data.get("image")
        if image and hasattr(image, "content_type"):
            validate_image(image)
        return image

    def _clean_data_block(self, cleaned, *, detail):
        model_key = cleaned.get("model_choice")
        spec = registry.MODELS.get(model_key)
        if spec is None:
            self.add_error("model_choice", _("Select a model."))
            return None
        selected = cleaned.get("field_keys") or []
        if self.fields_order:
            ordered = [k for k in self.fields_order if k in selected]
            selected = ordered + [k for k in selected if k not in ordered]
        valid = {key for key, _label in spec.field_choices(detail=detail)}
        unknown = [key for key in selected if key not in valid]
        if unknown:
            self.add_error("field_keys", _("These fields are not available for %(model)s: %(fields)s")
                           % {"model": spec.label, "fields": ", ".join(unknown)})
        if not selected:
            self.add_error("field_keys", _("Select at least one field."))
        ordering = cleaned.get("ordering") or ""
        if ordering and not (spec.get(ordering) and spec.get(ordering).orderable):
            self.add_error("ordering", _("This field cannot be used to order %(model)s.") % {"model": spec.plural})
        variables = [v for v in cleaned.get("variables") or [] if v in spec.variable_paths]
        filters = []
        if len(self.filter_rows) > MAX_FILTERS:
            raise ValidationError(_("A block can have at most %(n)s filters.") % {"n": MAX_FILTERS})
        for row in self.filter_rows:
            field_spec = spec.get(row["field"])
            op = row.get("op")
            if field_spec is None or not field_spec.filterable:
                raise ValidationError(_("Filter field %(field)s is not available for %(model)s.")
                                      % {"field": row["field"], "model": spec.label})
            if op not in registry.OPERATORS_BY_KIND[field_spec.kind]:
                raise ValidationError(_("Filter on %(field)s: choose a valid operator.") % {"field": field_spec.label})
            try:
                registry.coerce_value(field_spec, op, row.get("value"))
            except (ValueError, TypeError) as exc:
                raise ValidationError(_("Filter on %(field)s: %(error)s")
                                      % {"field": field_spec.label, "error": exc}) from exc
            filters.append({"field": field_spec.key, "op": op,
                            "value": "" if op in registry.NO_VALUE_OPERATORS else str(row.get("value", "")).strip()})
        config = {"model": model_key, "fields": selected, "ordering": ordering,
                  "direction": cleaned.get("direction") or "asc"}
        return config, variables, filters

    def clean(self):
        cleaned = super().clean()
        block_type = cleaned.get("block_type")
        variables, filters, config = [], [], {}
        if block_type in {BlockType.TABULAR, BlockType.DETAIL}:
            result = self._clean_data_block(cleaned, detail=block_type == BlockType.DETAIL)
            if result:
                config, variables, filters = result
        elif block_type == BlockType.CHART:
            key = cleaned.get("chart_key")
            if key not in charts.CHARTS:
                self.add_error("chart_key", _("Select a chart."))
            config = {"chart_key": key, "date_range": cleaned.get("date_range")}
            variables = list(cleaned.get("variables") or [])
        elif block_type == BlockType.STOCK:
            stock_type = cleaned.get("stock_type")
            if stock_type not in StockType.values:
                self.add_error("stock_type", _("Select a stock type."))
            config = {"stock_type": stock_type}
            if stock_type == StockType.COVER_PAGE:
                config |= {"title": cleaned.get("title", ""), "subtitle": cleaned.get("subtitle", "")}
            elif stock_type == StockType.TEXT_BLOCK:
                if not cleaned.get("text_content"):
                    self.add_error("text_content", _("Enter the text of this block."))
                config["text_content"] = cleaned.get("text_content", "")
            elif stock_type == StockType.IMAGE:
                config["title"] = cleaned.get("title", "")
                has_image = cleaned.get("image") or (self.instance.image and not cleaned.get("remove_image"))
                if not has_image:
                    self.add_error("image", _("Upload the image to show."))
        elif block_type == BlockType.WIDGET:
            widget_type = cleaned.get("widget_type")
            if widget_type not in REPORT_WIDGET_TYPES:
                self.add_error("widget_type", _("Select a widget."))
            raw_w_config = cleaned.get("widget_config") or "{}"
            try:
                w_config = json.loads(raw_w_config) if isinstance(raw_w_config, str) else (raw_w_config or {})
                if not isinstance(w_config, dict):
                    raise TypeError(_("Widget config must be a JSON object."))
                if widget_type in REPORT_WIDGET_TYPES:
                    from dojo.pro.dashboards.widgets import validate_config  # noqa: PLC0415 -- lazy import avoids circular dependency
                    validate_config(widget_type, w_config)
            except Exception as exc:
                self.add_error("widget_config", str(exc))
                w_config = {}
            config = {"widget_type": widget_type, "config": w_config}
            variables = list(cleaned.get("variables") or [])
            filters = []
        self.block_config, self.block_variables, self.block_filters = config, variables, filters
        return cleaned

    def save(self, commit=True):  # noqa: FBT002 -- Django's ModelForm signature
        block = super().save(commit=False)
        block.config = self.block_config
        block.variables = self.block_variables
        block.filters = self.block_filters
        keeps_image = block.block_type == BlockType.STOCK and self.block_config.get("stock_type") in {
            StockType.COVER_PAGE, StockType.IMAGE}
        if block.image and (not keeps_image or (self.cleaned_data.get("remove_image") and not self.files.get("image"))):
            block.image.delete(save=False)
            block.image = ""
        if commit:
            block.save()
        return block


class ReportTemplateForm(forms.ModelForm):
    class Meta:
        model = ReportTemplate
        fields = ("name", "description", "theme")
        widgets = {
            "name": forms.TextInput(attrs={"class": "dd-input"}),
            "description": forms.Textarea(attrs={"class": "dd-input", "rows": 3}),
            "theme": forms.Select(attrs={"class": "dd-select"}),
        }
        help_texts = {
            "name": _("A name for this template; generated reports are named after it by default."),
            "theme": _("Colours, font size, images and footer applied to HTML and PDF output."),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["theme"].empty_label = _("No Theme (Use Defaults)")
        self.fields["theme"].queryset = ReportTheme.objects.order_by("name")
        self.block_ids = []

    def clean(self):
        cleaned = super().clean()
        raw = self.data.getlist("blocks") if hasattr(self.data, "getlist") else []
        try:
            ids = [int(v) for v in raw]
        except (TypeError, ValueError):
            raise ValidationError(_("The block list is invalid.")) from None
        if len(ids) > MAX_TEMPLATE_BLOCKS:
            raise ValidationError(_("A template can have at most %(n)s blocks.") % {"n": MAX_TEMPLATE_BLOCKS})
        existing = set(ReportBlock.objects.filter(id__in=ids).values_list("id", flat=True))
        missing = [i for i in ids if i not in existing]
        if missing:
            raise ValidationError(_("Some blocks no longer exist: %(ids)s") % {"ids": ", ".join(map(str, missing))})
        self.block_ids = ids
        return cleaned


FORMAT_CHOICES = [(OutputFormat.HTML, _("HTML")), (OutputFormat.PDF, _("PDF")), (OutputFormat.CSV, _("CSV")),
                  (OutputFormat.XLSX, _("Excel")), (OutputFormat.JSON, _("JSON"))]
SCOPE_SELECT_LIMIT = 2000


class GenerateReportForm(forms.Form):
    name = forms.CharField(label=_("Report Name"), max_length=200, required=False,
                           widget=forms.TextInput(attrs={"class": "dd-input", "style": "width: 100%"}))
    scope_id = forms.CharField(required=False)
    file_format = forms.ChoiceField(label=_("Output Format"), choices=FORMAT_CHOICES, initial=OutputFormat.HTML,
                                    widget=forms.RadioSelect(attrs={"class": "sr-only"}))

    def __init__(self, *args, variable="", scope_queryset=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.variable = variable
        self.scope_too_many = False
        if variable:
            label = Variable(variable).label
            count = scope_queryset.count()
            if count > SCOPE_SELECT_LIMIT:
                self.scope_too_many = True
                self.fields["scope_id"] = forms.IntegerField(
                    label=label, min_value=1, widget=forms.NumberInput(attrs={"class": "dd-input", "style": "width: 100%"}),
                    help_text=_("There are %(n)s to choose from: enter the ID.") % {"n": count})
            else:
                from dojo.pro.reporting.services import scope_label  # noqa: PLC0415 -- lazy import, avoids circular dependency
                choices = [("", _("Select %(what)s") % {"what": label})] + [
                    (obj.pk, scope_label(variable, obj)) for obj in scope_queryset[:SCOPE_SELECT_LIMIT]]
                self.fields["scope_id"] = forms.ChoiceField(label=label, choices=choices,
                                                            widget=forms.Select(attrs={"class": "dd-select",
                                                                                       "style": "width: 100%"}))
            self.fields["scope_id"].required = True


def _parse_recipients(text, bad):
    """
    The bare addresses in the Recipients box: one entry per line (or ;), each a bare address or ``Name <address>``
    (several on a line separated by commas). Only the address is kept; an entry that cannot be parsed is added to
    ``bad`` as typed.
    """
    found = []
    for raw in re.split(r"[\r\n;]+", text):
        entry = raw.strip()
        if not entry:
            continue
        if "<" in entry or '"' in entry:
            pairs = getaddresses([entry])
            if all(address and "@" in address for _name, address in pairs):
                found.extend(address for _name, address in pairs)
            else:
                bad.append(entry)
        else:
            found.extend(part for part in re.split(r"[\s,]+", entry) if part)
    return found


class ReportScheduleForm(GenerateReportForm):

    """
    A schedule: the Generate form's name, object and format, plus the cadence builder, time zone, recipients and
    Enabled. ``editor`` saves it; ``owner`` is who it runs as (the editor for a new schedule).
    """

    cadence = forms.ChoiceField(label=_("Cadence"), choices=Cadence.choices, initial=Cadence.DAILY,
                                widget=forms.Select(attrs={"class": "dd-select", "data-pro-cadence": ""}))
    minute = forms.IntegerField(label=_("Minute"), min_value=0, max_value=59, initial=0, required=False,
                                widget=forms.NumberInput(attrs={"class": "dd-input"}))
    hour = forms.IntegerField(label=_("Hour"), min_value=0, max_value=23, initial=6, required=False,
                              widget=forms.NumberInput(attrs={"class": "dd-input"}))
    weekday = forms.TypedChoiceField(label=_("Weekday"), choices=WEEKDAYS, coerce=int, initial=1, required=False,
                                     widget=forms.Select(attrs={"class": "dd-select"}))
    day = forms.IntegerField(label=_("Day of Month"), min_value=1, max_value=28, initial=1, required=False,
                             help_text=_("1 to 28, so every month has the day."),
                             widget=forms.NumberInput(attrs={"class": "dd-input"}))
    expression = forms.CharField(label=_("Cron Expression"), max_length=100, required=False,
                                 help_text=_("Five fields: minute hour day-of-month month day-of-week, for example "
                                             "0 6 * * 1-5. The minute is one number: a schedule runs at most once "
                                             "an hour."),
                                 widget=forms.TextInput(attrs={"class": "dd-input", "style": "width: 100%",
                                                               "placeholder": "0 6 * * 1-5"}))
    timezone = forms.ChoiceField(label=_("Time Zone"), initial="UTC",
                                 help_text=_("The cadence runs on this zone's clock."),
                                 widget=forms.Select(attrs={"class": "dd-select", "style": "width: 100%"}))
    recipients = forms.CharField(
        label=_("Recipients"), required=False, max_length=4000,
        help_text=_("Email addresses of DefectDojo users, one per line (Name <address> works too). Each run emails the file to them, and "
                    "only if every one of them can see everything the report covers. Leave empty to only generate "
                    "the report into Generated Reports."),
        widget=forms.Textarea(attrs={"class": "dd-input", "rows": 3, "style": "width: 100%",
                                     "placeholder": "name@example.com"}))
    enabled = forms.BooleanField(label=_("Enabled"), required=False, initial=True,
                                 help_text=_("A paused schedule is kept but never runs."),
                                 widget=forms.CheckboxInput(attrs={"class": "dd-checkbox"}))

    def __init__(self, *args, editor, owner, **kwargs):
        super().__init__(*args, **kwargs)
        self.editor = editor
        self.owner = owner
        self.fields["name"].label = _("Name")
        self.fields["name"].max_length = 255
        self.fields["name"].help_text = _("Carried onto every report this schedule generates. Blank uses the "
                                          "template name.")
        self.fields["file_format"].label = _("Format")
        from dojo.pro.reporting.schedules import timezone_choices  # noqa: PLC0415 -- lazy import, avoids a cycle
        self.fields["timezone"].choices = timezone_choices()
        self.scope = None

    def clean(self):
        from dojo.pro.reporting import schedules  # noqa: PLC0415 -- lazy import, avoids circular dependency
        from dojo.pro.reporting.services import resolve_scope  # noqa: PLC0415 -- lazy import

        cleaned = super().clean()
        if self.variable and cleaned.get("scope_id") not in {None, ""}:
            try:
                self.scope = resolve_scope(self.editor, self.variable, cleaned["scope_id"])
            except PermissionDenied:
                # The same words whether the object does not exist or the editor may not view it
                self.add_error("scope_id", _("Choose an object you can view."))
            else:
                if self.owner != self.editor:
                    try:
                        resolve_scope(self.owner, self.variable, cleaned["scope_id"])
                    except PermissionDenied:
                        self.add_error("scope_id", _("The schedule's owner cannot view this object, and a schedule "
                                                     "runs as its owner."))
        elif not self.variable:
            from dojo.pro.reporting.services import Scope  # noqa: PLC0415 -- lazy import
            self.scope = Scope()
        cadence = cleaned.get("cadence")
        missing = {Cadence.HOURLY: ("minute",), Cadence.DAILY: ("minute", "hour"),
                   Cadence.WEEKLY: ("minute", "hour", "weekday"), Cadence.MONTHLY: ("minute", "hour", "day"),
                   Cadence.CUSTOM: ("expression",)}.get(cadence, ())
        for name in missing:
            if cleaned.get(name) in {None, ""} and name not in self.errors:
                self.add_error(name, _("This field is required."))
        if cadence and not any(name in self.errors for name in (*missing, "timezone")):
            expression = schedules.build_expression(
                cadence, minute=cleaned.get("minute"), hour=cleaned.get("hour"), weekday=cleaned.get("weekday"),
                day=cleaned.get("day"), expression=cleaned.get("expression"))
            target = "expression" if cadence == Cadence.CUSTOM else "cadence"
            try:
                if schedules.next_run(expression, cleaned["timezone"], tz_now()) is None:
                    self.add_error(target, _("This cadence never runs."))
                else:
                    cleaned["trigger_expression"] = expression
            except ValidationError as exc:
                self.add_error(target, exc)
        return cleaned

    def clean_recipients(self):
        from dojo.pro.reporting import schedules  # noqa: PLC0415 -- lazy import, avoids circular dependency

        addresses, seen, bad = [], set(), []
        for address in _parse_recipients(self.cleaned_data.get("recipients") or "", bad):
            if address and schedules.address_key(address) not in seen:
                seen.add(schedules.address_key(address))
                addresses.append(address)
        if len(addresses) > MAX_SCHEDULE_RECIPIENTS:
            raise ValidationError(_("A schedule emails at most %(n)s recipients.") % {"n": MAX_SCHEDULE_RECIPIENTS})
        for address in addresses:
            try:
                validate_email(address)
            except ValidationError:
                bad.append(address)
        if bad:
            raise ValidationError(_("Not an email address: %(a)s") % {"a": ", ".join(bad)})
        if outside := schedules.unknown_recipients(addresses, self.editor):
            # The same words whether or not someone the editor cannot see has the address (the Triage Engine rule)
            raise ValidationError(_("Scheduled report emails go only to DefectDojo users, and %(a)s is not the email "
                                    "address of an active user you can see.") % {"a": ", ".join(outside)})
        return addresses


# ---------- Calendar Feeds & Exports ----------

def _multi(label, placeholder):
    return forms.MultipleChoiceField(label=label, required=False, widget=forms.SelectMultiple(
        attrs={"class": "dd-select", "style": "width: 100%", "data-placeholder": placeholder}))


class CalendarFilterForm(forms.Form):

    """Pro's calendar filters (Engagements, Tests, Engagement Status, Engagement/Test Lead, Engagement Type, Test Type)."""

    include_engagements = forms.BooleanField(label=_("Engagements"), required=False, initial=True,
                                             widget=forms.CheckboxInput(attrs={"class": "dd-checkbox"}))
    include_tests = forms.BooleanField(label=_("Tests"), required=False, initial=True,
                                       widget=forms.CheckboxInput(attrs={"class": "dd-checkbox"}))
    engagement_statuses = _multi(_("Engagement Status"), _("Any Engagement Status"))
    leads = _multi(_("Engagement/Test Lead"), _("Any Lead"))
    engagement_types = _multi(_("Engagement Type"), _("Any Engagement Type"))
    test_types = _multi(_("Test Type"), _("Any Test Type"))

    def __init__(self, *args, user=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["engagement_statuses"].choices = list(ENGAGEMENT_STATUS_CHOICES)
        self.fields["engagement_types"].choices = [(t, t) for t in ENGAGEMENT_TYPES]
        leads = get_authorized_users(Permissions.Product_View, user=user).values_list("id", "username")[:500]
        self.fields["leads"].choices = [(UNASSIGNED_LEAD, _("Unassigned")), *((str(i), n) for i, n in leads)]
        self.fields["test_types"].choices = [(str(i), n) for i, n in
                                             Test_Type.objects.order_by("name").values_list("id", "name")[:1000]]

    def clean(self):
        cleaned = super().clean()
        if not cleaned.get("include_engagements") and not cleaned.get("include_tests"):
            raise ValidationError(_("Choose Engagements, Tests or both."))
        return cleaned

    def filter_values(self):
        data = self.cleaned_data
        return {"include_engagements": data["include_engagements"], "include_tests": data["include_tests"],
                "engagement_statuses": list(data["engagement_statuses"]),
                "engagement_types": list(data["engagement_types"]), "leads": list(data["leads"]),
                "test_types": list(data["test_types"])}


class CalendarExportForm(CalendarFilterForm):

    """A one-off export: Pro's required Start Date and End Date."""

    start_date = forms.DateField(label=_("Start Date"), widget=forms.DateInput(
        attrs={"type": "date", "class": "dd-input w-full"}, format="%Y-%m-%d"))
    end_date = forms.DateField(label=_("End Date"), widget=forms.DateInput(
        attrs={"type": "date", "class": "dd-input w-full"}, format="%Y-%m-%d"))

    def clean(self):
        cleaned = super().clean()
        start, end = cleaned.get("start_date"), cleaned.get("end_date")
        if start and end:
            if end < start:
                self.add_error("end_date", _("End Date must be on or after Start Date."))
            elif (end - start).days > MAX_EXPORT_DAYS:
                self.add_error("end_date", _("Export at most %(days)s days at a time.") % {"days": MAX_EXPORT_DAYS})
        return cleaned


class CalendarFeedForm(CalendarFilterForm):

    """A subscription feed: a name and a window that moves with today."""

    name = forms.CharField(label=_("Name"), max_length=100, widget=forms.TextInput(
        attrs={"class": "dd-input", "style": "width: 100%", "autocomplete": "off"}),
        help_text=_("Shown as the calendar's name in your calendar app."))
    days_before = forms.IntegerField(label=_("Days Before Today"), min_value=0, max_value=MAX_FEED_DAYS_BEFORE,
                                     initial=DEFAULT_FEED_DAYS,
                                     widget=forms.NumberInput(attrs={"class": "dd-input"}),
                                     help_text=_("Events that ended up to this many days ago (at most 365)."))
    days_after = forms.IntegerField(label=_("Days After Today"), min_value=1, max_value=MAX_FEED_DAYS_AFTER,
                                    initial=DEFAULT_FEED_DAYS,
                                    widget=forms.NumberInput(attrs={"class": "dd-input"}),
                                    help_text=_("Events that start up to this many days ahead (at most 730)."))

    field_order = ("name", "include_engagements", "include_tests", "engagement_statuses", "leads",
                   "engagement_types", "test_types", "days_before", "days_after")
