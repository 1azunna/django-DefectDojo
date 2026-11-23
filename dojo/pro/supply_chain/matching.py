"""
Matching an asset's components against the synced malicious-package records (spec: ai-sensei.md "Supply Chain
Security", Matching).

A component is (ecosystem, name, version). It is never matched on its name alone: a component whose ecosystem is not
known is not checked, and a component without a version matches only a record that affects every version.
"""
import re
from functools import reduce
from operator import or_
from pathlib import PurePosixPath
from typing import NamedTuple

from django.db.models import Q
from packaging.version import InvalidVersion, Version

from dojo.models import Finding
from dojo.pro.archived import live
from dojo.pro.supply_chain.constants import ECOSYSTEM_OF_PURL_TYPE, SCAN_TYPE


class Component(NamedTuple):
    ecosystem: str
    name: str
    version: str


# Single-ecosystem scanners: the scan type names the ecosystem of every component it reports.
SCAN_TYPE_ECOSYSTEM = {
    "NPM Audit Scan": "npm", "NPM Audit v7+ Scan": "npm", "Yarn Audit Scan": "npm", "pnpm Audit Scan": "npm",
    "Retire.js Scan": "npm", "pip-audit Scan": "PyPI", "Bundler-Audit Scan": "RubyGems", "CargoAudit Scan": "crates.io",
    "Govulncheck Scanner": "Go", "Govulncheck Scanner V2": "Go", "Nancy Scan": "Go", "Composer Audit Scan": "Packagist",
}
# Manifest and lock files, by their lower-cased base name.
MANIFEST_ECOSYSTEM = {
    "package.json": "npm", "package-lock.json": "npm", "npm-shrinkwrap.json": "npm", "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm",
    "pipfile": "PyPI", "pipfile.lock": "PyPI", "poetry.lock": "PyPI", "pyproject.toml": "PyPI", "uv.lock": "PyPI",
    "setup.py": "PyPI", "setup.cfg": "PyPI",
    "go.mod": "Go", "go.sum": "Go",
    "pom.xml": "Maven", "gradle.lockfile": "Maven", "build.gradle": "Maven", "build.gradle.kts": "Maven",
    "cargo.lock": "crates.io", "cargo.toml": "crates.io",
    "gemfile": "RubyGems", "gemfile.lock": "RubyGems",
    "packages.lock.json": "NuGet", "packages.config": "NuGet",
    "composer.lock": "Packagist", "composer.json": "Packagist",
}
MANIFEST_SUFFIX_ECOSYSTEM = ((".gemspec", "RubyGems"), (".csproj", "NuGet"), (".fsproj", "NuGet"),
                             (".vbproj", "NuGet"))
REQUIREMENTS = re.compile(r"^requirements[\w.-]*\.(txt|in)$")


def normalize(ecosystem, name):
    """A package name as its registry compares it (PyPI PEP 503; crates.io `-`/`_`; most registries ignore case)."""
    name = (name or "").strip()
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    if ecosystem == "crates.io":
        return name.lower().replace("_", "-")
    if ecosystem in {"npm", "NuGet", "RubyGems", "Packagist"}:
        return name.lower()
    return name  # Go module paths and Maven coordinates are case-sensitive


def component_ecosystem(scan_type, file_path):
    """The ecosystem of a finding's component: its scanner's, else its manifest's; None when neither says."""
    if scan_type in SCAN_TYPE_ECOSYSTEM:
        return SCAN_TYPE_ECOSYSTEM[scan_type]
    base = PurePosixPath((file_path or "").replace("\\", "/").strip()).name.lower()
    if not base:
        return None
    if base in MANIFEST_ECOSYSTEM:
        return MANIFEST_ECOSYSTEM[base]
    if REQUIREMENTS.match(base):
        return "PyPI"
    for suffix, ecosystem in MANIFEST_SUFFIX_ECOSYSTEM:
        if base.endswith(suffix):
            return ecosystem
    return None


# --------------------------------------------------------------------------------------------------
# Versions (OSV ranges)
# --------------------------------------------------------------------------------------------------

class Uncomparable(Exception):  # noqa: N818 -- a signal, not an error

    """The version cannot be ordered against the range's versions."""


NUMERIC = re.compile(r"^\d+$")


def _dotted(version):
    """(release tuple, pre-release tuple or None) of a dotted numeric version, or Uncomparable."""
    text = version.strip()
    if text[:1] in {"v", "V"}:
        text = text[1:]
    text = text.split("+", 1)[0]
    release, _sep, pre = text.partition("-")
    parts = release.split(".")
    if not release or not all(NUMERIC.match(part) for part in parts):
        raise Uncomparable(version)
    numbers = tuple(int(part) for part in parts)
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers = numbers[:-1]
    if not pre:
        return numbers, None
    return numbers, tuple((0, int(token), "") if NUMERIC.match(token) else (1, 0, token)
                          for token in re.split(r"[.-]", pre))


def _key(ecosystem, version):
    if ecosystem == "PyPI":
        try:
            return Version(version)
        except InvalidVersion as exc:
            raise Uncomparable(version) from exc
    release, pre = _dotted(version)
    # A pre-release sorts before its release: (release, 0, pre) < (release, 1, ()).
    return (release, 0, pre) if pre is not None else (release, 1, ())


def _same_version(ecosystem, a, b):
    if a == b:
        return True
    try:
        return _key(ecosystem, a) == _key(ecosystem, b)
    except (Uncomparable, TypeError):
        return False


def _range_affects(ecosystem, events, version):
    """OSV's evaluation: walk the events in version order; ``introduced`` opens, ``fixed``/``last_affected`` close."""
    key = _key(ecosystem, version)
    keyed = []
    for event in events:
        if not isinstance(event, dict) or len(event) != 1:
            continue
        (kind, value), = event.items()
        if kind not in {"introduced", "fixed", "last_affected", "limit"} or not isinstance(value, str):
            continue
        keyed.append((None if (kind == "introduced" and value == "0") else _key(ecosystem, value), kind))
    affected = False
    for bound, kind in sorted(keyed, key=lambda item: (item[0] is not None, item[0] if item[0] is not None else ())):
        if kind == "introduced" and (bound is None or key >= bound):
            affected = True
        elif (kind == "fixed" and key >= bound) or (kind == "last_affected" and key > bound):
            affected = False
        elif kind == "limit" and key >= bound:
            return False
    return affected


def record_affects(record, version):
    """Whether ``record`` (a MaliciousPackage) names this version of its package ("" when unknown)."""
    if record.all_versions:
        return True
    if not version:
        return False
    ecosystem = record.ecosystem
    if any(_same_version(ecosystem, listed, version) for listed in record.affected_versions or ()):
        return True
    for entry in record.affected_ranges or ():
        if not isinstance(entry, dict) or entry.get("type") not in {"SEMVER", "ECOSYSTEM"}:
            return True  # a GIT (or unknown) range cannot be compared: affected
        try:
            if _range_affects(ecosystem, entry.get("events") or [], version):
                return True
        except (Uncomparable, TypeError):
            return True  # cannot be compared: affected (Pro's rule)
    return False


# --------------------------------------------------------------------------------------------------
# An asset's components, and their matches
# --------------------------------------------------------------------------------------------------

def dependency_name(purl_type, namespace, name):
    if not namespace:
        return name
    return f"{namespace}{':' if purl_type == 'maven' else '/'}{name}"


def components_of(product_id):
    """
    ({Component}, number of components without an ecosystem) of one asset, in two queries: its active findings with a
    component name (not the Supply Chain Security test's own) and the Dependency records tied to it.
    """
    from dojo.pro.attack_surface.models import Dependency  # noqa: PLC0415 -- app registry

    components, unknown = set(), set()
    rows = (live(Finding.objects.filter(test__engagement__product_id=product_id, active=True))
            .exclude(test__test_type__name=SCAN_TYPE).exclude(component_name__isnull=True).exclude(component_name="")
            .values_list("component_name", "component_version", "file_path", "test__test_type__name",
                         "test__scan_type").distinct())
    for name, version, file_path, test_type, scan_type in rows:
        ecosystem = component_ecosystem(scan_type or test_type, file_path) or component_ecosystem(test_type, file_path)
        if ecosystem is None:
            unknown.add((name.strip(), (version or "").strip()))
        else:
            components.add(Component(ecosystem, name.strip(), (version or "").strip()))
    for purl_type, namespace, name, version in (Dependency.objects.filter(asset_ties__product_id=product_id)
                                                .values_list("purl_type", "namespace", "name", "version").distinct()):
        ecosystem = ECOSYSTEM_OF_PURL_TYPE.get(purl_type)
        if ecosystem is not None:
            components.add(Component(ecosystem, dependency_name(purl_type, namespace, name), version))
    # The same package spelled two ways (Left_Pad and left_pad) is one component.
    unique = {}
    for component in sorted(components):
        unique.setdefault((component.ecosystem, normalize(component.ecosystem, component.name), component.version),
                          component)
    return set(unique.values()), len(unknown)


def records_for(components):
    """{(ecosystem, normalized name): [MaliciousPackage]} for the components' packages, in one query."""
    from dojo.pro.supply_chain.models import MaliciousPackage  # noqa: PLC0415 -- app registry

    names = {}
    for component in components:
        names.setdefault(component.ecosystem, set()).add(normalize(component.ecosystem, component.name))
    if not names:
        return {}
    found = {}
    query = reduce(or_, (Q(ecosystem=ecosystem, normalized_name__in=sorted(values)) for ecosystem, values in names.items()))
    for row in MaliciousPackage.objects.filter(query).order_by("osv_id", "id"):
        found.setdefault((row.ecosystem, row.normalized_name), []).append(row)
    return found


def find_matches(components):
    """{Component: [MaliciousPackage that affects it]} for the components a record names (one query)."""
    records = records_for(components)
    matches = {}
    for component in components:
        rows = [row for row in records.get((component.ecosystem, normalize(component.ecosystem, component.name)), ())
                if record_affects(row, component.version)]
        if rows:
            matches[component] = rows
    return matches
