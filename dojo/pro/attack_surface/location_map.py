"""
Location Map (P8 8.3; remediation-explorer.md "Location Map"): one asset's locations as regions (one per location
type), groups (what the locations share: a host, a directory, a package, a repository, an issuer) and locations,
the nodes and edges the hierarchy canvas draws.

Every read is for one asset the user may view, and only from the user's authorized data: URL locations in
``get_authorized_locations(Location_View)`` that the asset references or one of the asset's findings references,
and the asset's findings in ``get_authorized_findings(Finding_View)``. Findings counts are distinct active findings
of the asset, so a finding recorded on two locations of one group counts once there, and another asset's findings
on a shared location never count.

Bounds: a page is at most ``limit`` groups of a region (or locations of a group), ``MAP_PER_LEVEL`` on the first
load and never more than ``MAP_MAX_LIMIT``; what the page leaves out is one summary node with its counts. Each read
runs a fixed number of aggregate queries per region, whatever the asset's size; the views run them under the
hierarchy statement timeout.
"""
from dataclasses import dataclass

from django.db.models import (
    Case,
    CharField,
    Count,
    F,
    Func,
    IntegerField,
    Max,
    Min,
    Q,
    Value,
    When,
)
from django.db.models.functions import Cast, Coalesce, Concat, NullIf
from django.http import Http404
from django.urls import reverse
from django.utils.translation import gettext_lazy as _

from dojo.authorization.roles_permissions import Permissions
from dojo.finding.queries import get_authorized_findings
from dojo.location.models import Location, LocationFindingReference
from dojo.location.queries import authorized_product_references
from dojo.pro.archived import live
from dojo.pro.attack_surface.constants import SEVERITIES
from dojo.pro.attack_surface.models import (
    Certificate,
    CertificateAsset,
    CertificateFinding,
    ContainerImage,
    ContainerImageAsset,
    ContainerImageFinding,
)
from dojo.pro.attack_surface.queries import visible_locations
from dojo.pro.explorer.constants import NUMERICAL_SEVERITY, SEVERITY_BY_NUMERICAL
from dojo.product.queries import get_authorized_products
from dojo.url.models import URL

MAP_PER_LEVEL = 10  # groups per region on the first load, Pro's default Load amount
MAP_LOAD_AMOUNTS = (5, 10, 25, 50, 100)  # Pro's Load amounts
MAP_MAX_LIMIT = MAP_LOAD_AMOUNTS[-1]  # the most groups or locations one Load returns
VALUE_LENGTH = 2048  # Location.location_value
ROOT_DIRECTORY = "."  # the group of a source file whose path has no directory
NO_ISSUER = "(no issuer)"

ACTIVE = "Active"
MITIGATED = "Mitigated"


@dataclass(frozen=True)
class Region:
    key: str
    label: str
    groups_label: str  # what a group is, in the plural ("hosts"), for the summary node


REGIONS = (
    Region("url", _("URLs"), _("hosts")),
    Region("code", _("Source Code"), _("directories")),
    Region("dependency", _("Dependencies"), _("packages")),
    Region("image", _("Container Images"), _("repositories")),
    Region("certificate", _("Certificates"), _("issuers")),
)
REGION_BY_KEY = {region.key: region for region in REGIONS}


def asset_or_404(user, product_id):
    """The live asset the user may view, else 404."""
    product = live(get_authorized_products(Permissions.Product_View, user)).filter(pk=product_id).first()
    if product is None:
        raise Http404
    return product


# --------------------------------------------------------------------------------------------------
# Sources: for each region, its locations annotated with ``group``, ``value``, ``label`` and ``lid``, and the pairs of a location
# with one of the asset's active findings, annotated with ``group``, ``value``, ``fid`` and ``sev``. ``value`` is the location's
# key within its region (the URL, the path, name@version, or the record id) and ``label`` what is shown.
# --------------------------------------------------------------------------------------------------

def _no_id():
    return Value(None, output_field=IntegerField())


def _directory(field):
    """The directory of a path (everything before its last "/"), or ROOT_DIRECTORY."""
    return Case(When(**{f"{field}__contains": "/"},
                     then=Func(F(field), Value("/[^/]*$"), Value(""), function="regexp_replace",
                               output_field=CharField())),
                default=Value(ROOT_DIRECTORY), output_field=CharField())


def _image_label(prefix=""):
    head = Concat(F(f"{prefix}registry"), Value("/"), F(f"{prefix}repository"), output_field=CharField())
    return Case(
        When(Q(**{f"{prefix}digest_known": True}) & ~Q(**{f"{prefix}digest": ""}),
             then=Concat(head, Value("@"), F(f"{prefix}digest"), output_field=CharField())),
        When(~Q(**{f"{prefix}tag": ""}), then=Concat(head, Value(":"), F(f"{prefix}tag"), output_field=CharField())),
        default=head, output_field=CharField())


class Sources:

    """The locations and finding pairs of one asset for one user, per region (querysets; nothing runs here)."""

    def __init__(self, user, product):
        self.user = user
        self.product = product
        self.findings = live(get_authorized_findings(Permissions.Finding_View, user=user)).filter(
            test__engagement__product=product).order_by()
        self.active = self.findings.filter(active=True).values("id")

    def locations(self, key):
        return getattr(self, f"_{key}_locations")()

    def pairs(self, key):
        return getattr(self, f"_{key}_pairs")()

    # URLs: the user's URL locations the asset references, or one of the asset's findings references.
    def _url_ids(self):
        referenced = (Q(id__in=authorized_product_references(self.user).filter(product=self.product)
                        .values("location_id"))
                      | Q(id__in=LocationFindingReference.objects.filter(finding__in=self.findings.values("id"))
                          .values("location_id")))
        return (visible_locations(self.user).filter(location_type=URL.LOCATION_TYPE).filter(referenced)
                .order_by().values("id"))

    def _url_locations(self):
        return (Location.objects.filter(id__in=self._url_ids()).order_by()
                .annotate(group=Coalesce(F("url__host"), Value(""), output_field=CharField()),
                        value=F("location_value"), label=F("location_value"), lid=F("id")))

    def _url_pairs(self):
        return (LocationFindingReference.objects.filter(location_id__in=self._url_ids(), finding__in=self.active)
                .order_by()
                .annotate(group=Coalesce(F("location__url__host"), Value(""), output_field=CharField()),
                        value=F("location__location_value"), fid=F("finding_id"),
                        sev=F("finding__numerical_severity")))

    # Source Code: the asset's findings' file paths, by directory.
    def _code_findings(self):
        return self.findings.exclude(file_path__isnull=True).exclude(file_path="")

    def _code_locations(self):
        return self._code_findings().annotate(group=_directory("file_path"), value=F("file_path"),
                                            label=F("file_path"), lid=_no_id())

    def _code_pairs(self):
        return self._code_findings().filter(active=True).annotate(group=_directory("file_path"), value=F("file_path"),
                                                                fid=F("id"), sev=F("numerical_severity"))

    # Dependencies: the asset's findings' components (name@version), by package name.
    def _dependency_findings(self):
        return self.findings.exclude(component_name__isnull=True).exclude(component_name="")

    @staticmethod
    def _component():
        return Concat(F("component_name"), Value("@"), Coalesce(F("component_version"), Value("")),
                      output_field=CharField())

    def _dependency_locations(self):
        component = self._component()
        return self._dependency_findings().annotate(group=F("component_name"), value=component, label=component,
                                                  lid=_no_id())

    def _dependency_pairs(self):
        return self._dependency_findings().filter(active=True).annotate(
            group=F("component_name"), value=self._component(), fid=F("id"), sev=F("numerical_severity"))

    # Container Images: the images the asset runs, by registry/repository.
    def _image_ids(self):
        return ContainerImageAsset.objects.filter(product=self.product).order_by().values("image_id")

    def _image_locations(self):
        return (ContainerImage.objects.filter(id__in=self._image_ids()).order_by()
                .annotate(group=Concat(F("registry"), Value("/"), F("repository"), output_field=CharField()),
                        value=Cast("id", CharField()), label=_image_label(), lid=F("id")))

    def _image_pairs(self):
        return (ContainerImageFinding.objects.filter(image_id__in=self._image_ids(), finding__in=self.active)
                .order_by()
                .annotate(group=Concat(F("image__registry"), Value("/"), F("image__repository"),
                                     output_field=CharField()),
                        value=Cast("image_id", CharField()), fid=F("finding_id"),
                        sev=F("finding__numerical_severity")))

    # Certificates: the certificates seen on the asset, by issuer.
    def _certificate_ids(self):
        return CertificateAsset.objects.filter(product=self.product).order_by().values("certificate_id")

    @staticmethod
    def _issuer(prefix=""):
        return Coalesce(NullIf(F(f"{prefix}issuer"), Value("")), Value(NO_ISSUER), output_field=CharField())

    def _certificate_locations(self):
        return (Certificate.objects.filter(id__in=self._certificate_ids()).order_by()
                .annotate(group=self._issuer(), value=Cast("id", CharField()),
                        label=Coalesce(NullIf(F("common_name"), Value("")), F("sha256_fingerprint"),
                                       output_field=CharField()),
                        lid=F("id")))

    def _certificate_pairs(self):
        return (CertificateFinding.objects.filter(certificate_id__in=self._certificate_ids(), finding__in=self.active)
                .order_by()
                .annotate(group=self._issuer("certificate__"), value=Cast("certificate_id", CharField()),
                        fid=F("finding_id"), sev=F("finding__numerical_severity")))


# --------------------------------------------------------------------------------------------------
# Nodes
# --------------------------------------------------------------------------------------------------

def _severity(code):
    return SEVERITY_BY_NUMERICAL.get(code)


def _node(node_id, kind, region, name, *, parent_id=None, level=0, locations=0, findings=0, worst=None, children=0,
          has_more=False, location_id=None, value=None, url=None):
    return {
        "id": node_id,
        "node_kind": kind,
        "location_type": region.key,
        "location_type_label": str(region.label),
        "name": name,
        "location_id": location_id,
        "location_value": value,
        "url": url,
        "status": ACTIVE if findings else MITIGATED,
        "parent_id": parent_id,
        "level": level,
        "locations_count": locations,
        "findings_count": findings,
        "severity": _severity(worst),
        "total_children": children,
        "has_more_children": has_more,
    }


def region_id(region):
    return f"type:{region.key}"


def group_id(region, group):
    return f"group:{region.key}:{group}"


def _leaf_url(region, lid):
    if lid is None:
        return None
    if region.key == "url":
        return reverse("pro_location", args=[lid])
    if region.key == "image":
        return reverse("pro_container_image", args=[lid])
    return None


def _summary(locations, pairs):
    """(locations, groups, findings, worst) of a set of locations and its pairs: two aggregates."""
    counted = locations.aggregate(locations=Count("value", distinct=True), groups=Count("group", distinct=True))
    found = pairs.aggregate(findings=Count("fid", distinct=True), worst=Min("sev"))
    return counted["locations"], counted["groups"], found["findings"], found["worst"]


def _page(locations, pairs, field, offset, limit, **extra):
    """
    One page of the ``field`` values (groups, or the locations of a group), most active findings first, then by name,
    and the summary of the values after it. Values with findings come from the pairs, ordered by their count; the
    rest from the locations, by name. Seven queries whatever the size (six for an empty page).
    Returns ``(rows, total, rest)``: each row has ``field``, ``locations``, ``findings``, ``worst`` and ``extra``.
    """
    hits = pairs.values(field).annotate(n=Count("fid", distinct=True), w=Min("sev")).order_by("-n", field)
    hit_count = hits.count()
    quiet = locations.exclude(**{f"{field}__in": pairs.values(field)}).values(field).distinct().order_by(field)
    found = list(hits[offset:offset + limit])
    # Always one query, so the count of queries does not depend on where the page falls.
    calm = list(quiet[max(0, offset - hit_count):max(0, offset - hit_count) + limit])[:limit - len(found)]
    names = [row[field] for row in found] + [row[field] for row in calm]
    details = {row[field]: row for row in locations.filter(**{f"{field}__in": names}).values(field)
               .annotate(locations=Count("value", distinct=True), **extra)} if names else {}
    findings = {row[field]: (row["n"], row["w"]) for row in found}
    rows = [{**details.get(name, {field: name, "locations": 0}), "findings": findings.get(name, (0, None))[0],
             "worst": findings.get(name, (0, None))[1]} for name in names]
    total = locations.aggregate(n=Count(field, distinct=True))["n"]
    end = offset + limit
    rest_locations = locations.exclude(**{f"{field}__in": hits.values(field)[:end]})
    rest_pairs = pairs.exclude(**{f"{field}__in": hits.values(field)[:end]})
    if end > hit_count:
        rest_locations = rest_locations.exclude(**{f"{field}__in": quiet[:end - hit_count]})
    return rows, total, _summary(rest_locations, rest_pairs)


def _more(parent_id, region, level, offset, rest, *, of_groups):
    """The summary node of what a page left out (``rest`` = locations, groups, findings, worst)."""
    locations, groups, findings, worst = rest
    left = groups if of_groups else locations
    noun = region.groups_label if of_groups else _("locations")
    return _node(f"more:{parent_id}:{offset}", "more", region, f"{left} more {noun}", parent_id=parent_id,
                 level=level, locations=locations, findings=findings, worst=worst, children=left)


def group_page(sources, region, offset, limit):
    """
    One page of a region's groups with an edge from the region to each, and the summary node of the groups after
    it. Returns ``(nodes, edges, total)``.
    """
    rows, total, rest = _page(sources.locations(region.key), sources.pairs(region.key), "group", offset, limit)
    parent = region_id(region)
    nodes, edges = [], []
    for row in rows:
        node_id = group_id(region, row["group"])
        nodes.append(_node(node_id, "group", region, row["group"], parent_id=parent, level=1,
                           locations=row["locations"], findings=row["findings"], worst=row["worst"],
                           children=row["locations"], has_more=row["locations"] > 0))
        edges.append({"source_id": parent, "target_id": node_id})
    if rest[1]:
        more = _more(parent, region, 1, offset + len(rows), rest, of_groups=True)
        nodes.append(more)
        edges.append({"source_id": parent, "target_id": more["id"]})
    return nodes, edges, total


def location_page(sources, region, group, offset, limit):
    """One page of a group's locations, and the summary node of those after it. Returns ``(nodes, edges, total)``."""
    rows, total, rest = _page(sources.locations(region.key).filter(group=group),
                              sources.pairs(region.key).filter(group=group), "value", offset, limit,
                              shown=Max("label"), record=Max("lid"))
    parent = group_id(region, group)
    nodes, edges = [], []
    for row in rows:
        node_id = f"loc:{region.key}:{row['value']}"
        nodes.append(_node(node_id, "location", region, row.get("shown") or row["value"], parent_id=parent, level=2,
                           locations=1, findings=row["findings"], worst=row["worst"], location_id=row.get("record"),
                           value=row["value"], url=_leaf_url(region, row.get("record"))))
        edges.append({"source_id": parent, "target_id": node_id})
    if rest[0]:
        more = _more(parent, region, 2, offset + len(rows), rest, of_groups=False)
        nodes.append(more)
        edges.append({"source_id": parent, "target_id": more["id"]})
    return nodes, edges, total


def load_map(user, product, per_level=MAP_PER_LEVEL):
    """
    The first view of the map: each region that has locations, with its first ``per_level`` groups and the summary
    of the rest. A fixed number of queries per region (two for an empty one).
    """
    sources = Sources(user, product)
    summary, nodes, edges = [], [], []
    for region in REGIONS:
        locations, groups, findings, worst = _summary(sources.locations(region.key), sources.pairs(region.key))
        summary.append({"type": region.key, "label": str(region.label), "locations": locations, "groups": groups,
                        "findings": findings})
        if not locations:
            continue
        page, page_edges, _total = group_page(sources, region, 0, per_level)
        drawn = sum(1 for node in page if node["node_kind"] == "group")
        nodes.append(_node(region_id(region), "type", region, str(region.label), locations=locations,
                           findings=findings, worst=worst, children=groups, has_more=groups > drawn))
        nodes.extend(page)
        edges.extend(page_edges)
    return {"asset": {"id": product.id, "name": product.name}, "location_types": summary, "nodes": nodes,
            "edges": edges, "limits": {"per_level": per_level, "max_limit": MAP_MAX_LIMIT}}


def expand(user, product, region, group, offset, limit):
    """A Load: the next page of a region's groups (``group`` empty) or of a group's locations."""
    sources = Sources(user, product)
    if group is None:
        nodes, edges, total = group_page(sources, region, offset, limit)
        drawn = sum(1 for node in nodes if node["node_kind"] == "group")
    else:
        nodes, edges, total = location_page(sources, region, group, offset, limit)
        drawn = sum(1 for node in nodes if node["node_kind"] == "location")
    return {"nodes": nodes, "edges": edges, "total": total, "offset": offset, "limit": limit,
            "has_more": offset + drawn < total}


def node_stats(user, product, region, group=None, value=None):
    """A node's distinct active findings by severity (one GROUP BY)."""
    pairs = Sources(user, product).pairs(region.key)
    if group is not None:
        pairs = pairs.filter(group=group)
    if value is not None:
        pairs = pairs.filter(value=value)
    counts = dict(pairs.values("sev").annotate(n=Count("fid", distinct=True)).values_list("sev", "n"))
    rows = [{"severity": name, "count": counts.get(NUMERICAL_SEVERITY[name], 0)} for name in SEVERITIES]
    return {"rows": rows, "total": sum(row["count"] for row in rows)}
