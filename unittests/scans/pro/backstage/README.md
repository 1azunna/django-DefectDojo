# Backstage catalog fixtures

Doc-derived (hand-built from the Backstage Software Catalog API reference), not recorded. Every uid, cursor,
hostname and email is a placeholder.

| File | Follows |
|---|---|
| `entities_check.json` | `GET /api/catalog/entities/by-query` response shape (`items`, `totalItems`, `pageInfo`), https://backstage.io/docs/features/software-catalog/software-catalog-api/#get-entitiesby-query |
| `entities_page1.json` | the same endpoint, first page with `pageInfo.nextCursor`; Component entities as in https://backstage.io/docs/features/software-catalog/descriptor-format/#kind-component |
| `entities_page2.json` | the same endpoint, last page (no `nextCursor`); one component annotated `backstage.io/orphan`, https://backstage.io/docs/features/software-catalog/well-known-annotations/#backstageioorphan |
| `entities_by_refs.json` | `POST /api/catalog/entities/by-refs` response (`items` in request order), https://backstage.io/docs/features/software-catalog/software-catalog-api/#post-entitiesby-refs; System, Group and User entities as in https://backstage.io/docs/features/software-catalog/descriptor-format/ |
