"""
Licence policy evaluation over SPDX licence expressions (spec: ai-sensei.md "Supply Chain Security", Licence policy).

An identifier is denied when a denied entry matches it, needs review when a review entry matches it or the allowed
list is not empty and no allowed entry matches it, and is allowed otherwise. Entries are case-insensitive and may use
``*``; deprecated identifiers match their current form. ``OR`` is as acceptable as its most acceptable part, ``AND``
as its strictest; ``WITH`` is decided by its licence. An empty expression, ``NOASSERTION`` or ``NONE`` declares no
licence (review when the policy flags unknown licences); an expression that does not parse needs review.
"""
import re

from django.db.models import Q

from dojo.pro.supply_chain.constants import ALLOWED, DENIED, REVIEW

RANK = {ALLOWED: 0, REVIEW: 1, DENIED: 2}
UNKNOWN = {"", "NOASSERTION", "NONE"}
# Deprecated SPDX identifiers and their current form.
DEPRECATED = {
    **{f"{family}-{version}": f"{family}-{version}-only"
       for family, versions in (("GPL", ("1.0", "2.0", "3.0")), ("LGPL", ("2.0", "2.1", "3.0")),
                                ("AGPL", ("1.0", "3.0")), ("GFDL", ("1.1", "1.2", "1.3")))
       for version in versions},
    **{f"{family}-{version}+": f"{family}-{version}-or-later"
       for family, versions in (("GPL", ("1.0", "2.0", "3.0")), ("LGPL", ("2.0", "2.1", "3.0")),
                                ("AGPL", ("1.0", "3.0")), ("GFDL", ("1.1", "1.2", "1.3")))
       for version in versions},
}
DEPRECATED_UPPER = {key.upper(): value.upper() for key, value in DEPRECATED.items()}
TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9.+:-]+)")
ENTRY = re.compile(r"^[A-Za-z0-9.+:*-]+$")


class ExpressionError(ValueError):

    """The text is not an SPDX licence expression."""


def canonical(identifier):
    """The upper-cased current form of a licence identifier."""
    upper = identifier.strip().upper()
    return DEPRECATED_UPPER.get(upper, upper)


def entry_matches(entry, identifier):
    """Whether a policy entry (case-insensitive, ``*`` any run) matches a licence identifier."""
    pattern = canonical(entry)
    if "*" not in pattern:
        return pattern == canonical(identifier)
    regex = "".join(".*" if part == "*" else re.escape(part) for part in re.split(r"(\*)", pattern))
    return re.fullmatch(regex, canonical(identifier)) is not None or re.fullmatch(regex, identifier.upper()) is not None


def valid_entry(entry):
    """A policy entry is one licence identifier, optionally with ``*`` (never an expression)."""
    return ENTRY.match(entry or "") is not None


def _tokens(expression):
    tokens, position = [], 0
    while position < len(expression):
        if not expression[position:].strip():
            break
        match = TOKEN.match(expression, position)
        if match is None:
            raise ExpressionError(expression)
        tokens.append(match.group(1))
        position = match.end()
    return tokens


def parse(expression):
    """A tree: ("id", text) | ("with", id, exception) | ("and"|"or", left, right). ExpressionError when it fails."""
    tokens = _tokens(expression)
    position = 0

    def peek():
        return tokens[position].upper() if position < len(tokens) else None

    def take():
        nonlocal position
        if position >= len(tokens):
            raise ExpressionError(expression)
        position += 1
        return tokens[position - 1]

    def primary():
        word = take()
        if word == "(":
            node = disjunction()
            if take() != ")":
                raise ExpressionError(expression)
            return node
        if word == ")" or word.upper() in {"AND", "OR", "WITH"}:
            raise ExpressionError(expression)
        node = ("id", word)
        if peek() == "WITH":
            take()
            exception = take()
            if exception in {"(", ")"}:
                raise ExpressionError(expression)
            node = ("with", word, exception)
        return node

    def conjunction():
        node = primary()
        while peek() == "AND":
            take()
            node = ("and", node, primary())
        return node

    def disjunction():
        node = conjunction()
        while peek() == "OR":
            take()
            node = ("or", node, conjunction())
        return node

    tree = disjunction()
    if position != len(tokens):
        raise ExpressionError(expression)
    return tree


def decide_identifier(policy, identifier):
    """(verdict, reason or None) of one licence identifier."""
    if any(entry_matches(entry, identifier) for entry in policy.denied_licenses or ()):
        return DENIED, f"{identifier} is denied by the policy."
    if any(entry_matches(entry, identifier) for entry in policy.review_licenses or ()):
        return REVIEW, f"{identifier} needs a review under the policy."
    if policy.allowed_licenses and not any(entry_matches(entry, identifier) for entry in policy.allowed_licenses):
        return REVIEW, f"{identifier} is not on the policy's allowed list."
    return ALLOWED, None


def _decide(policy, node):
    kind = node[0]
    if kind in {"id", "with"}:
        verdict, reason = decide_identifier(policy, node[1])
        return verdict, [reason] if reason else []
    left, right = _decide(policy, node[1]), _decide(policy, node[2])
    if kind == "and":
        verdict = max(left[0], right[0], key=RANK.__getitem__)
        return verdict, left[1] + right[1]
    chosen = min(left, right, key=lambda result: RANK[result[0]])
    return chosen[0], chosen[1] if chosen[0] != ALLOWED else []


def evaluate(policy, expression):
    """(verdict, reasons) of a licence expression under ``policy``."""
    text = (expression or "").strip()
    if text.upper() in UNKNOWN:
        if policy.flag_unknown:
            return REVIEW, ["No license is declared."]
        return ALLOWED, []
    try:
        tree = parse(text)
    except ExpressionError:
        return REVIEW, [f'"{text[:200]}" is not a valid SPDX license expression.']
    return _decide(policy, tree)


def policy_for(product):
    """The licence policy in effect for an asset (its own, else the default); None when that one is disabled."""
    from dojo.pro.supply_chain.models import LicensePolicy  # noqa: PLC0415 -- app registry

    query = Q(product__isnull=True) | (Q(product_id=product.id) if product is not None else Q(pk__in=[]))
    candidates = {row.product_id: row for row in LicensePolicy.objects.filter(query)}
    chosen = candidates.get(product.id) if product is not None else None
    if chosen is None:
        chosen = candidates.get(None)
    return chosen if chosen is not None and chosen.enabled else None
