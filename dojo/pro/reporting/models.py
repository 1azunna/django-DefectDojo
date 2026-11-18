"""
Reporting models (Pro's "Universal Reports").

``ReportTheme``          colours, font size, header/footer images and footer text applied to HTML/PDF output.
``ReportBlock``          one reusable section of a report: tabular, detail, chart or stock. Its type-specific
                         settings live in ``config`` (validated by ``ui.forms.ReportBlockForm`` and read through
                         ``blocks.BlockConfig``), its narrowing in ``variables`` and ``filters``.
``ReportTemplate``       an ordered list of blocks (``ReportTemplateBlock``) plus an optional theme.
``GeneratedReport``      one asynchronous generation request and its output file.
``ReportSchedule``       a template generated on a cron cadence as its owner, and emailed to DefectDojo users.
``ReportScheduleRun``    one run of a schedule: its slot, status, error, generated report and delivery.
``CalendarFeed``         a user's iCal subscription: its filters and the SHA-256 of its token (never the token).

Uploaded images and generated files are stored under MEDIA_ROOT with random names. They are never linked
directly (``/media/`` only serves OSS ``FileUpload`` rows): images are inlined into the report and generated
files are served by the authorized download view.
"""
import uuid
from pathlib import Path

from django.conf import settings
from django.core.validators import MaxValueValidator, MinValueValidator, RegexValidator
from django.db import models
from django.utils.translation import gettext_lazy as _

from dojo.pro.reporting.constants import (
    DEFAULT_COLORS,
    DEFAULT_FONT_SIZE,
    FONT_SIZE_MAX,
    FONT_SIZE_MIN,
    BlockType,
    Delivery,
    OutputFormat,
    ReportStatus,
    RunStatus,
    RunTrigger,
    Variable,
)

hex_color = RegexValidator(r"^#[0-9a-fA-F]{6}$", _("Enter a colour as #RRGGBB."))


def _random_name(prefix, filename):
    suffix = Path(filename or "").suffix.lower()[:8]
    return f"pro_reporting/{prefix}/{uuid.uuid4().hex}{suffix}"


def theme_image_path(instance, filename):
    return _random_name("themes", filename)


def block_image_path(instance, filename):
    return _random_name("blocks", filename)


def report_file_path(instance, filename):
    return _random_name("generated", filename)


def _color(label, key):
    return models.CharField(max_length=7, default=DEFAULT_COLORS[key], validators=[hex_color], verbose_name=label)


class ReportTheme(models.Model):
    name = models.CharField(max_length=200, verbose_name=_("Name"))
    primary_color = _color(_("Primary Color"), "primary_color")
    secondary_color = _color(_("Secondary Color"), "secondary_color")
    accent_color = _color(_("Accent Color"), "accent_color")
    text_color = _color(_("Text Color"), "text_color")
    background_color = _color(_("Background Color"), "background_color")
    base_font_size = models.PositiveSmallIntegerField(
        default=DEFAULT_FONT_SIZE, validators=[MinValueValidator(FONT_SIZE_MIN), MaxValueValidator(FONT_SIZE_MAX)],
        verbose_name=_("Base Font Size"))
    header_image = models.FileField(upload_to=theme_image_path, blank=True, verbose_name=_("Header Image"))
    footer_image = models.FileField(upload_to=theme_image_path, blank=True, verbose_name=_("Footer Image"))
    footer_text = models.CharField(max_length=300, blank=True, default="", verbose_name=_("Footer Text"))
    show_page_numbers = models.BooleanField(default=True, verbose_name=_("Show Page Numbers"))
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("-id",)

    def __str__(self):
        return self.name


class ReportBlock(models.Model):
    name = models.CharField(max_length=200, verbose_name=_("Name"))
    block_type = models.CharField(max_length=16, choices=BlockType.choices, verbose_name=_("Block Type"))
    header = models.CharField(max_length=300, blank=True, default="", verbose_name=_("Header"))
    description = models.TextField(blank=True, default="", verbose_name=_("Description"))
    config = models.JSONField(default=dict, blank=True)
    variables = models.JSONField(default=list, blank=True)
    filters = models.JSONField(default=list, blank=True)
    image = models.FileField(upload_to=block_image_path, blank=True, verbose_name=_("Image"))
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("-id",)

    def __str__(self):
        return self.name


class ReportTemplate(models.Model):
    name = models.CharField(max_length=200, verbose_name=_("Name"))
    description = models.TextField(blank=True, default="", verbose_name=_("Description"))
    theme = models.ForeignKey(ReportTheme, null=True, blank=True, on_delete=models.SET_NULL,
                              related_name="templates", verbose_name=_("Theme"))
    blocks = models.ManyToManyField(ReportBlock, through="ReportTemplateBlock", related_name="templates")
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("-id",)

    def __str__(self):
        return self.name


class ReportTemplateBlock(models.Model):
    template = models.ForeignKey(ReportTemplate, on_delete=models.CASCADE, related_name="template_blocks")
    block = models.ForeignKey(ReportBlock, on_delete=models.CASCADE, related_name="template_blocks")
    order = models.PositiveIntegerField(default=0)

    class Meta:
        ordering = ("order", "id")
        indexes = [models.Index(fields=["template", "order"])]

    def __str__(self):
        return f"{self.template_id}:{self.order}:{self.block_id}"


class GeneratedReport(models.Model):
    template = models.ForeignKey(ReportTemplate, null=True, blank=True, on_delete=models.SET_NULL,
                                 related_name="generated_reports")
    name = models.CharField(max_length=200, verbose_name=_("Report Name"))
    template_name = models.CharField(max_length=200, blank=True, default="")
    scope_type = models.CharField(max_length=16, choices=Variable.choices, blank=True, default="")
    scope_id = models.PositiveIntegerField(null=True, blank=True)
    scope_label = models.CharField(max_length=400, blank=True, default="")
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
                                     related_name="+")
    requested_at = models.DateTimeField(auto_now_add=True)
    status = models.CharField(max_length=16, choices=ReportStatus.choices, default=ReportStatus.PENDING)
    file_format = models.CharField(max_length=8, choices=OutputFormat.choices)
    file = models.FileField(upload_to=report_file_path, blank=True, max_length=255)
    file_size = models.PositiveBigIntegerField(null=True, blank=True)
    error_message = models.TextField(blank=True, default="")
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ("-id",)
        indexes = [models.Index(fields=["requested_by", "-requested_at"]), models.Index(fields=["status"])]

    def __str__(self):
        return f"{self.name} ({self.get_file_format_display()})"


class ReportSchedule(models.Model):

    """
    A template generated on a five-field cron cadence, evaluated in ``timezone``. Every run generates as
    ``created_by`` (the owner) with the owner's permissions at run time, and emails the file to ``recipients``
    (addresses of active DefectDojo users; see ``schedules.py``).
    """

    name = models.CharField(max_length=255, blank=True, default="", verbose_name=_("Name"),
                            help_text=_("Carried onto every report this schedule generates. Blank uses the "
                                        "template name."))
    template = models.ForeignKey(ReportTemplate, on_delete=models.CASCADE, related_name="schedules",
                                 verbose_name=_("Report Template"))
    file_format = models.CharField(max_length=8, choices=OutputFormat.choices, verbose_name=_("Format"))
    scope_type = models.CharField(max_length=16, choices=Variable.choices, blank=True, default="")
    scope_id = models.PositiveIntegerField(null=True, blank=True)
    scope_label = models.CharField(max_length=400, blank=True, default="")
    trigger_expression = models.CharField(max_length=100, verbose_name=_("Cadence"))
    timezone = models.CharField(max_length=64, default="UTC", verbose_name=_("Time Zone"))
    recipients = models.JSONField(default=list, blank=True)
    enabled = models.BooleanField(default=True, verbose_name=_("Enabled"))
    next_run = models.DateTimeField(null=True, blank=True)
    last_run = models.DateTimeField(null=True, blank=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("-id",)
        indexes = [models.Index(fields=["enabled", "next_run"])]

    def __str__(self):
        return self.display_name

    @property
    def display_name(self):
        return self.name or (self.template.name if self.template_id else "")


class ReportScheduleRun(models.Model):

    """One run of a schedule. (schedule, slot) is unique, so a slot is never run twice."""

    schedule = models.ForeignKey(ReportSchedule, on_delete=models.CASCADE, related_name="runs")
    trigger = models.CharField(max_length=16, choices=RunTrigger.choices, default=RunTrigger.SCHEDULED)
    slot = models.DateTimeField()
    status = models.CharField(max_length=16, choices=RunStatus.choices, default=RunStatus.PENDING)
    attempts = models.PositiveSmallIntegerField(default=0)
    recipients = models.JSONField(default=list, blank=True)
    # Recipients the mail server refused while accepting the message for the others (status Partly Sent)
    refused_recipients = models.JSONField(default=list, blank=True)
    delivery = models.CharField(max_length=16, choices=Delivery.choices, blank=True, default="")
    report = models.ForeignKey(GeneratedReport, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    # What the emailed report covered (asset and organization ids), so a linked download re-checks it
    coverage = models.JSONField(default=dict, blank=True)
    error_message = models.TextField(blank=True, default="")
    created = models.DateTimeField(auto_now_add=True)
    dispatched_at = models.DateTimeField(null=True, blank=True)
    claimed_at = models.DateTimeField(null=True, blank=True)
    retry_at = models.DateTimeField(null=True, blank=True)
    sent_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ("-id",)
        constraints = [models.UniqueConstraint(fields=["schedule", "slot"], name="pro_reporting_run_slot_once")]
        indexes = [models.Index(fields=["status", "retry_at"]), models.Index(fields=["schedule", "-id"])]

    def __str__(self):
        return f"{self.schedule_id}:{self.slot:%Y-%m-%d %H:%M}:{self.status}"


class CalendarFeed(models.Model):

    """
    An iCal subscription URL of one user. The feed lists the engagements and tests ``user`` may view when a calendar
    client fetches it, narrowed by the filters below, in a window that moves with today. Only ``lookup`` (the public
    part of the token) and the SHA-256 of the whole token are stored; the token is shown once, when it is issued.
    """

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="+")
    name = models.CharField(max_length=100, verbose_name=_("Name"))
    lookup = models.CharField(max_length=16, unique=True)
    token_hash = models.CharField(max_length=64)
    include_engagements = models.BooleanField(default=True, verbose_name=_("Engagements"))
    include_tests = models.BooleanField(default=True, verbose_name=_("Tests"))
    engagement_statuses = models.JSONField(default=list, blank=True)
    engagement_types = models.JSONField(default=list, blank=True)
    test_types = models.JSONField(default=list, blank=True)
    leads = models.JSONField(default=list, blank=True)  # user ids, and "null" for no lead (Pro's values)
    days_before = models.PositiveSmallIntegerField(default=90, validators=[MaxValueValidator(365)],
                                                   verbose_name=_("Days Before Today"))
    days_after = models.PositiveSmallIntegerField(default=90, validators=[MinValueValidator(1),
                                                                         MaxValueValidator(730)],
                                                  verbose_name=_("Days After Today"))
    created = models.DateTimeField(auto_now_add=True)
    rotated = models.DateTimeField(null=True, blank=True)
    last_used = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ("-id",)

    def __str__(self):
        return self.name
