"""
Universal Parser definitions (connectors-import.md "Universal Parser"): pro_ingest side tables only.

A parser owns one ``dojo.Test_Type`` named ``Universal Parser - <label>``; findings it imports live in ordinary OSS
tests of that type. Mappings are rows (one per DefectDojo field and input path); every save of the mappings is kept
as a revision.
"""
import pghistory
from django.conf import settings
from django.db import models
from django.utils.translation import gettext_lazy as _

from dojo.pro.ingest.constants import LABEL_MAX_LENGTH, SCAN_TYPE_PREFIX


class UniversalParser(models.Model):

    class FileType(models.TextChoices):
        CSV = "CSV", "CSV"
        JSON = "JSON", "JSON"
        XML = "XML", "XML"

    label = models.CharField(_("Label"), max_length=LABEL_MAX_LENGTH, unique=True,
                             help_text=_("Unique; cannot be changed after creation."))
    active = models.BooleanField(_("Active"), default=True)
    file_type = models.CharField(_("File Type"), max_length=4, choices=FileType.choices)
    records_path = models.CharField(_("Records Path"), max_length=500, blank=True,
                                    help_text=_("Where the finding objects sit in a JSON or XML file; empty for CSV "
                                                "or a top-level array."))
    static_tool = models.BooleanField(_("Static Tool"), default=False)
    dynamic_tool = models.BooleanField(_("Dynamic Tool"), default=False)
    soc = models.BooleanField(_("SOC Alerts"), default=False)
    test_type = models.ForeignKey("dojo.Test_Type", on_delete=models.PROTECT, related_name="+")
    identity_generation = models.PositiveIntegerField(default=0)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created_at = models.DateTimeField(_("Created"), auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("id",)
        verbose_name = _("Universal Parser")

    def __str__(self):
        return self.label

    @property
    def scan_type(self) -> str:
        return f"{SCAN_TYPE_PREFIX}{self.label}"


class UniversalParserMapping(models.Model):
    parser = models.ForeignKey(UniversalParser, on_delete=models.CASCADE, related_name="mappings")
    defectdojo_field = models.CharField(max_length=64)
    query_path = models.CharField(max_length=500)
    scan_file_field = models.CharField(max_length=255)
    position = models.PositiveIntegerField(default=0)

    class Meta:
        ordering = ("position", "id")
        constraints = (
            models.UniqueConstraint(fields=("parser", "defectdojo_field", "query_path"),
                                    name="pro_ingest_mapping_unique_input"),
        )

    def __str__(self):
        return f"{self.defectdojo_field} <- {self.query_path}"

    def as_dict(self) -> dict:
        return {"defectdojo_field": self.defectdojo_field, "query_path": self.query_path,
                "scan_file_field": self.scan_file_field}


class UniversalParserRevision(models.Model):
    parser = models.ForeignKey(UniversalParser, on_delete=models.CASCADE, related_name="revisions")
    number = models.PositiveIntegerField()
    mappings = models.JSONField(default=list)
    identity_change = models.BooleanField(default=False)
    changed_fields = models.JSONField(default=list)
    saved_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
                                 related_name="+")
    saved_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("-number",)
        constraints = (
            models.UniqueConstraint(fields=("parser", "number"), name="pro_ingest_revision_unique_number"),
        )

    def __str__(self):
        return f"{self.parser} r{self.number}"


class SmartUpload(models.Model):

    """One Smart Upload: the stored file until its task has run, the upload's import options and the outcome."""

    class Status(models.TextChoices):
        QUEUED = "queued", _("Queued")
        RUNNING = "running", _("Running")
        DONE = "done", _("Done")
        FAILED = "failed", _("Failed")

    uploaded_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
                                    related_name="+")
    scan_type = models.CharField(max_length=200)
    file_name = models.CharField(max_length=255)
    scan_file = models.FileField(upload_to="pro_smart_upload/", max_length=255, blank=True)
    options = models.JSONField(default=dict)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.QUEUED)
    error = models.TextField(blank=True)
    parsed = models.PositiveIntegerField(default=0)
    routed = models.PositiveIntegerField(default=0)
    unassigned = models.PositiveIntegerField(default=0)
    created = models.DateTimeField(auto_now_add=True, db_index=True)
    finished = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ("-id",)
        verbose_name = _("Smart Upload")

    def __str__(self):
        return f"{self.scan_type}: {self.file_name}"


class UnassignedFinding(models.Model):

    """
    A parsed finding no asset took: the serialised unsaved Finding (``payload``), never an OSS Finding row, so it shows
    in no finding list, report or metric. ``fingerprint`` keeps an upload of the same scan from storing it twice.
    """

    upload = models.ForeignKey(SmartUpload, on_delete=models.CASCADE, related_name="unassigned_findings")
    scan_type = models.CharField(max_length=200, db_index=True)
    host = models.CharField(max_length=500, blank=True, db_index=True)
    title = models.CharField(max_length=511)
    severity = models.CharField(max_length=20)
    severity_order = models.PositiveSmallIntegerField(default=4)
    payload = models.JSONField(default=dict)
    fingerprint = models.CharField(max_length=64, unique=True)
    created = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ("severity_order", "-id")
        verbose_name = _("Unassigned Finding")

    def __str__(self):
        return self.title


@pghistory.track(pghistory.InsertEvent(), pghistory.DeleteEvent())
class HostAssignment(models.Model):

    """
    An explicit routing rule: findings on ``host`` (normalized) go to ``product``, whoever uploads the scan. Created by
    assigning findings (needs pro_ingest.add_hostassignment and Product_Edit on the asset), removed on the host rules
    page; never edited, and every insert and delete is kept by pghistory.
    """

    host = models.CharField(max_length=500, db_index=True)
    product = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="+")
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("id",)
        constraints = (
            models.UniqueConstraint(fields=("host", "product"), name="pro_ingest_host_assignment_unique"),
        )

    def __str__(self):
        return f"{self.host} -> {self.product_id}"
