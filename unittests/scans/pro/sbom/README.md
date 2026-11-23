# SBOM fixtures (P7 7.7)

Hand-built, sanitized samples for `unittests/pro/test_attack_surface_sbom.py`; no real product, person or address.

- `cyclonedx_1_4.json|xml`, `cyclonedx_1_5.json|xml`, `cyclonedx_1_6.json|xml`: the same four components per version
  (supplier with URL, author(s), the `defectdojo:support_level` / `defectdojo:end_of_support` properties, a nested
  component, a namespaced Maven package with publisher (1.4, 1.5) or manufacturer (1.6), a component without a
  pURL, and one with no metadata). Shapes follow the CycloneDX 1.4, 1.5 and 1.6 JSON and XML schemas
  (https://cyclonedx.org/docs/1.6/json/, https://cyclonedx.org/docs/1.6/xml/).
- `spdx_2_3.json`, `spdx_2_3.spdx`: the same packages in SPDX 2.3 JSON and tag-value (`supplier`, `originator`,
  `validUntilDate`, `PACKAGE-MANAGER purl` external references; https://spdx.github.io/spdx-spec/v2.3/).
- `cyclonedx_xxe.xml`: a CycloneDX XML document with an external entity, which must be refused.
