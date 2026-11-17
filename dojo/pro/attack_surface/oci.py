"""
Container image references as Pro's Container Image Locations record them (Pro's docs, "Container Image Locations"):

- registry: the host, lower-cased with no scheme; Docker Hub's names (none, ``docker.io``, ``registry-1.docker.io``,
  ...) become ``index.docker.io``;
- repository: the path within the registry; a Docker Hub official image gets the ``library/`` prefix, so
  ``nginx:1.25`` and ``docker.io/library/nginx:1.25`` are one image;
- digest: the manifest digest (``sha256:`` and 64 hex characters) when the scanner knows it;
- identity (the canonical value): ``registry/repository@sha256:<digest>`` when the digest is known, else
  ``registry/repository:tag``. A tag-only image and a digest image of one repository are different images on purpose.

Parsers report images as ``LocationData.image`` (``dojo/tools/locations.py``) without normalising them; this module
does it. No model imports: safe to import anywhere.
"""
import hashlib
import re

DOCKER_HUB = "index.docker.io"
DOCKER_HUB_ALIASES = frozenset({"", "docker.io", "index.docker.io", "registry-1.docker.io", "registry.docker.io",
                                "registry.hub.docker.com", "hub.docker.com"})
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
REGISTRY_LENGTH = 255
REPOSITORY_LENGTH = 512
TAG_LENGTH = 128  # the OCI distribution spec's limit
DIGEST_LENGTH = 71
SOURCE_LENGTH = 1024
REVISION_LENGTH = 255


def _text(value):
    return value.strip() if isinstance(value, str) else ""


def normalise(data):
    """
    The normalised parts of one reported image (a ``LocationData.image`` data dict), or None when it names no
    repository or a part is longer than a column holds.
    """
    if not isinstance(data, dict):
        return None
    registry = _text(data.get("registry")).lower()
    for scheme in ("https://", "http://"):
        registry = registry.removeprefix(scheme)
    registry = registry.rstrip("/")
    if registry in DOCKER_HUB_ALIASES:
        registry = DOCKER_HUB
    repository = _text(data.get("repository")).strip("/")
    if not repository:
        return None
    if registry == DOCKER_HUB and "/" not in repository:
        repository = f"library/{repository}"
    tag = _text(data.get("tag"))
    digest = _text(data.get("digest")).lower()
    digest_known = bool(DIGEST.match(digest))
    image = {
        "registry": registry,
        "repository": repository,
        "tag": tag,
        "digest": digest if digest_known else "",
        "digest_known": digest_known,
        "oci_source": _text(data.get("oci_source")),
        "oci_revision": _text(data.get("oci_revision")),
    }
    limits = {"registry": REGISTRY_LENGTH, "repository": REPOSITORY_LENGTH, "tag": TAG_LENGTH,
              "oci_source": SOURCE_LENGTH, "oci_revision": REVISION_LENGTH}
    if any(len(image[name]) > limit for name, limit in limits.items()):
        return None
    return image


def value(registry, repository, tag, digest, digest_known):
    """The canonical value (and identity): ``@digest`` when it is known, else ``:tag`` (nothing without a tag)."""
    head = f"{registry}/{repository}"
    if digest_known and digest:
        return f"{head}@{digest}"
    return f"{head}:{tag}" if tag else head


def identity_hash(canonical):
    """sha256 over the canonical value (a unique index cannot hold the value itself at any length)."""
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def purl(registry, repository, tag, digest, digest_known):
    """Pro's ``pkg:oci`` Package URL for exports (unencoded, as Pro writes it); the stored value is the reference."""
    name = repository.rsplit("/", 1)[-1]
    version = f"@{digest}" if digest_known and digest else ""
    return f"pkg:oci/{name}{version}?repository_url={registry}/{repository}" + (f"&tag={tag}" if tag else "")


def short_digest(digest):
    """The first 12 hex characters of a digest (Pro's short digest), or "" without one."""
    return digest.removeprefix("sha256:")[:12] if digest else ""
