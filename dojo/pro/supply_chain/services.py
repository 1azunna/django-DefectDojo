"""
Supply Chain Security: whether it is in effect, and the allow/warn/block answer for a list of components (spec:
ai-sensei.md "Supply Chain Security", Evaluate endpoint). The answer reads the local tables only: no outbound HTTP.
"""
from dojo.location.feature import locations_enabled
from dojo.pro.supply_chain import licenses
from dojo.pro.supply_chain.constants import (
    ALLOW,
    BLOCK,
    DENIED,
    ECOSYSTEM_OF_PURL_TYPE,
    FEED_NOT_SYNCED,
    FEED_SYNCED,
    FEED_UNSUPPORTED,
    REVIEW,
    WARN,
)
from dojo.pro.supply_chain.matching import Component, normalize, record_affects, records_for


def available():
    """Supply Chain Security is in effect: a superuser turned it on, and Locations (Pro's prerequisite) is on."""
    from dojo.pro.supply_chain.models import SupplyChainSettings  # noqa: PLC0415 -- app registry

    return locations_enabled() and SupplyChainSettings.load().enabled


def parse_purl(text):
    """(purl type, namespace, name, version) of ``pkg:<type>/[<namespace>/]<name>[@<version>]``; ValueError otherwise."""
    if not isinstance(text, str) or not text.startswith("pkg:"):
        msg = "not a Package URL"
        raise ValueError(msg)
    body = text[4:].lstrip("/").split("#", 1)[0].split("?", 1)[0]
    purl_type, _sep, rest = body.partition("/")
    if not purl_type or not rest:
        msg = "not a Package URL"
        raise ValueError(msg)
    path, _at, version = rest.rpartition("@") if "@" in rest.rsplit("/", 1)[-1] else (rest, "", "")
    namespace, _slash, name = path.rpartition("/")
    if not name:
        msg = "not a Package URL"
        raise ValueError(msg)
    return purl_type.lower(), namespace, name, version


def component_of(text):
    """The Component a Package URL names, or None when its type is not one of the feed's ecosystems."""
    purl_type, namespace, name, version = parse_purl(text)
    ecosystem = ECOSYSTEM_OF_PURL_TYPE.get(purl_type)
    if ecosystem is None:
        return None
    if namespace:
        name = f"{namespace}{':' if purl_type == 'maven' else '/'}{name}"
    return Component(ecosystem, name, version)


def feed_states():
    """{ecosystem: whether it ever synced successfully}, in one query."""
    from dojo.pro.supply_chain.models import MalwareFeedState  # noqa: PLC0415 -- app registry

    return dict(MalwareFeedState.objects.values_list("ecosystem", "last_synced_at"))


def evaluate_components(components, product=None):
    """
    {policy, results} for ``components`` ([{purl, license_expression?}], purls already validated): block when a
    record names the component or its licence is denied, warn when the licence needs review or the ecosystem's feed
    never synced (or the type is not one of the feed's), else allow. Writes nothing.
    """
    policy = licenses.policy_for(product)
    synced = feed_states()
    parsed = [(item, component_of(item["purl"])) for item in components]
    records = records_for({component for _item, component in parsed if component is not None})
    results = []
    for item, component in parsed:
        if component is None:
            feed, malware = FEED_UNSUPPORTED, []
        else:
            feed = FEED_SYNCED if synced.get(component.ecosystem) else FEED_NOT_SYNCED
            malware = [{"osv_id": row.osv_id, "summary": row.summary, "aliases": list(row.aliases or [])}
                       for row in records.get((component.ecosystem, normalize(component.ecosystem, component.name)), ())
                       if record_affects(row, component.version)]
        license_result = None
        if "license_expression" in item and policy is not None:
            verdict, reasons = licenses.evaluate(policy, item["license_expression"])
            license_result = {"verdict": verdict, "expression": item["license_expression"], "reasons": reasons}
        if malware or (license_result and license_result["verdict"] == DENIED):
            decision = BLOCK
        elif (license_result and license_result["verdict"] == REVIEW) or feed != FEED_SYNCED:
            decision = WARN
        else:
            decision = ALLOW
        results.append({"purl": item["purl"], "decision": decision, "malware": malware, "license": license_result,
                        "analysis": "off", "alerts": [], "malware_feed": feed})
    return {"policy": policy.id if policy is not None else None, "results": results}
