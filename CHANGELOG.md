## 0.17.4 (2026-12-17)

- Walk common IPv6 extension headers when decoding TCP segments.

## 0.17.3 (2026-12-17)

- Remove dead branch in render_text output.
- Validate IPv4 total length in frame decoding.

## 0.17.2 (2026-12-16)

- Add `post_handshake_auth` field to TLS flows (presence of the
  post_handshake_auth extension in the ClientHello).
- Bump schema_version to 17.

## 0.17.1 (2026-12-16)

- Restore valid pyproject.toml and dev extra.


## 0.17.0 (2026-12-16)

- Add `early_data` field to TLS flows (presence of the early_data extension
  in the ClientHello).
- Bump schema_version to 16.


# Changelog

## 0.16.0 (2026-12-16)

- Add `renegotiation` field to TLS flows (presence of the renegotiation_info
  extension in the ClientHello).
- Bump schema_version to 15.


## 0.15.0 (2026-12-16)

- Add `supported_versions` field to TLS flows: TLS versions offered by the
  client in the supported_versions extension, excluding GREASE values.
- `signature_algorithms` is preserved; `schema_version` bumped to 14.

## 0.14.0 (2026-12-16)

- Previous round changes.
