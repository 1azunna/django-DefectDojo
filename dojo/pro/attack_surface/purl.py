"""
Package URLs as Pro writes them (``pkg:<type>/<namespace>/<name>@<version>?<qualifiers>#<subpath>``), unencoded.

OSS findings carry no pURL, so a finding's component is synthesised as ``pkg:generic/<name>@<version>``, exactly as
Pro does when the scanner gave none. The Vulnerability Explorer's Affected Dependencies panel and the Dependencies
list both call these helpers, so one package reads the same on both pages. No model imports: safe to import anywhere.
"""
GENERIC = "generic"


def purl(purl_type, namespace, name, version="", qualifiers="", subpath=""):
    """The package URL of one identity; empty parts are left out."""
    head = f"pkg:{purl_type or GENERIC}/" + (f"{namespace}/" if namespace else "") + (name or "")
    return (head + (f"@{version}" if version else "") + (f"?{qualifiers}" if qualifiers else "")
            + (f"#{subpath}" if subpath else ""))


def component_purl(name, version):
    """The pURL Pro synthesises for a finding's component name and version."""
    return purl(GENERIC, "", name, version or "")
