# Changelog

## 0.16.0 (2026-12-16)

- Add `renegotiation` field to TLS flows (presence of the renegotiation_info
  extension in the ClientHello).
- Bump schema_version to 15.


## 0.15.0 (2026-12-16)

- Add `supported_versions` field to flow reports: TLS versions offered by the
  client in the supported_versions extension, excluding GREASE values.
- `signature_algorithms` is preserved; `schema_version` bumped to 14.

## 0.14.0 (2026-12-16)

- Previous round changes.
