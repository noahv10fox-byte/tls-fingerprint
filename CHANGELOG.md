## [0.14.0] - 2026-12-16

### Added
- `signature_algorithms`: list of non-GREASE signature algorithms in the ClientHello.

### Changed
- `schema_version` is now 13.

## [0.13.0] - 2026-12-16

### Added
- `supported_groups`: list of non-GREASE supported groups in the ClientHello.

### Changed
- `schema_version` is now 12.

# Changelog

## [0.12.0] - 2026-12-16

### Added
- `ech` field: reports whether the ClientHello carries an Encrypted Client
  Hello extension (type 65037).

### Changed
- `schema_version` is now 11.

## [0.11.0] - 2026-12-16

### Added
- `grease_versions`: list of GREASE supported-version values in the ClientHello,
  so randomized GREASE versions that JA3 and JA4 filter out are still visible.
- `schema_version` is now 10.

## [0.10.0] - 2026-12-16

### Added
- `grease_ciphers`: list of GREASE cipher suite values in the ClientHello, so
  randomized GREASE ciphers that JA3 and JA4 filter out are still visible.
- `schema_version` is now 8.

## [0.9.0] - 2026-12-15

### Added
- `grease_extensions`: list of GREASE extension types in the ClientHello, so
  randomized GREASE values that JA3 and JA4 filter out are still visible.
- `schema_version` is now 7.

## [0.8.0] - 2026-12-15

### Added
- `unknown_extensions`: list of ClientHello extension types that are not registered
  TLS extensions, so rare or custom extensions used by malware stand out.
- `schema_version` is now 6.

## [0.7.0] - 2026-12-14

### Added
- `ja4_o` field in each flow: JA4 fingerprint with ciphers and extensions in
  their original order (instead of sorted), useful to distinguish clients that
  share a sorted JA4. `null` when there is no ClientHello.
- `schema_version` is now 5.


## [0.6.0] - 2026-12-14

### Added
- `duplicate_extensions` field in each flow: extension types that appear more than once in the ClientHello.
- `schema_version` is now 4.

## [v0.4.0] - 2026-12-13

### Added

- JA4X server certificate fingerprint (`ja4x` field and `schema_version` 3),
  computed from the first certificate of a TLS 1.2 (or otherwise clear)
  handshake. Format `sha256(issuer OIDs)[:12]_sha256(subject OIDs)[:12]_sha256(extension OIDs)[:12]`.
  `null` in TLS 1.3, where the certificate is encrypted, or when no
  certificate is available.

## [v0.3.0] - 2026-12-13

### Added

- JA4S server fingerprint (`ja4s` field and `schema_version` 2).

All notable changes to this project will be documented in this file.

## [v0.2.0] - 2026-12-13

### Added
- `tls-fingerprint diff <a.pcap> <b.pcap>`: compare the fingerprints of two
  captures and report only what changed (JA3 added/removed, SNI added/removed,
  ALPN added/removed). Text and `--format json`; exit 0 if identical, 1 if
  there are differences, 2 if a file cannot be read.
- `.github/workflows/release.yml`: tag `v*` builds wheel + sdist and publishes
  them to the GitHub release.
- Robustness: a retransmitted ClientHello does not duplicate the flow; a
  ClientHello without extensions yields a valid fingerprint with empty lists;
  a file that is not a pcap exits 2 with a clear message.

### Changed
- Version bumped to 0.2.0.

## [v0.1.0] - 2026-12-12

### Added
- JA3, JA3S and JA4 fingerprints from pcap and pcapng files.
- `pcap` command with text, JSON and CSV output.
- Known-hashes matching via a small YAML subset.
