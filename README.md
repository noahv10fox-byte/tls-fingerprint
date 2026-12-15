# tls-fingerprint

JA3, JA3S and JA4 TLS fingerprints from pcap and pcapng files in pure Python,
with C2 family matching.

The tool reads a capture file, finds every TLS handshake, and prints the client
and server fingerprints of each conversation. Optionally it compares them with
a list of known fingerprints and names the matching family.

- No dependencies. Python 3.10 or newer, standard library only.
- Own pcap and pcapng readers, both byte orders.
- Own ClientHello and ServerHello parser.
- Stable text, JSON and CSV output, useful exit codes.
- Test corpus of hand-built captures and exact expected fingerprints.

## Install

```sh
python -m pip install .
# or, for development
python -m pip install -e ".[dev]"
```

## Usage

```
tls-fingerprint pcap <file> [--format text|json|csv] [--hashfile hashes/known.yml]
tls-fingerprint diff <a.pcap> <b.pcap> [--format text|json]
```

```sh
tls-fingerprint pcap capture.pcap
tls-fingerprint pcap capture.pcap --format json
tls-fingerprint pcap capture.pcap --format csv
tls-fingerprint pcap capture.pcap --hashfile hashes/known.yml
tls-fingerprint diff a.pcap b.pcap
tls-fingerprint diff a.pcap b.pcap --format json
```

The file may be a classic pcap or a pcapng file. The format is detected from
the first four bytes.

### Example: text output

Input: `tests/pcaps/client_server.pcap`, one TLS 1.3 conversation built by
hand (a ClientHello with SNI, then the ServerHello).

```sh
tls-fingerprint pcap tests/pcaps/client_server.pcap --hashfile hashes/known.yml
```

```text
pcap: tests/pcaps/client_server.pcap
flows: 1
matches: 1

flow 1: 10.0.0.10:50000 -> 10.0.0.20:443
  tls_version: TLS 1.3
  sni: example.com
  ja3: e0cbeb7cfa2cd2806d3d1f9e8f99b7a5
  ja3s: fe475b69302a615dc799ca14fbee4f37
  ja4: t13d1510h2_8daaf6152771_42e4ae2b70ac
  ja4s: t130200_1301_a56c5b993250
  ja4x: -
  alpn: h2
  session_ticket_size: -
  syn_to_client_hello_ms: -
  match: Example family (demo) (via ja3, ja4)
```

`-` means the value is not available for that flow: a ServerHello-only flow
has no JA3 and no JA4, a ClientHello-only flow has no JA3S, and a capture
without a SYN has no handshake delay.

### Example: JSON output

```sh
tls-fingerprint pcap tests/pcaps/client_server.pcap --format json --hashfile hashes/known.yml
```

```json
{
  "tool": "tls-fingerprint",
  "version": "0.9.0",
  "schema_version": 8,
  "pcap": "tests/pcaps/client_server.pcap",
  "flows": [
    {
      "src_ip": "10.0.0.10",
      "src_port": 50000,
      "dst_ip": "10.0.0.20",
      "dst_port": 443,
      "tls_version": "TLS 1.3",
      "sni": "example.com",
      "ja3": "e0cbeb7cfa2cd2806d3d1f9e8f99b7a5",
      "ja3s": "fe475b69302a615dc799ca14fbee4f37",
      "ja4": "t13d1510h2_8daaf6152771_42e4ae2b70ac",
      "ja4s": "t130200_1301_a56c5b993250",
      "ja4x": null,
      "duplicate_extensions": [],
      "unknown_extensions": [],
      "grease_extensions": [
        6682
      ],
      "grease_ciphers": [
        2570
      ],
      "ja4_o": "t13d1510h2_acb858a92679_42e4ae2b70ac",
      "alpn": "h2",
      "session_ticket_size": null,
      "syn_to_client_hello_ms": null,
      "matches": [
        {
          "family": "Example family (demo)",
          "fields": [
            "ja3",
            "ja4"
          ],
          "source": "this repository, tests/pcaps/clienthello_sni.pcap"
        }
      ]
    }
  ]
}
```

`schema_version` is `8`. v0.2.0 had `schema_version` 1; v0.3.0 added `ja4s`;
v0.5.0 adds `ja4x` to the flow object. v0.6.0 adds `ja4_o`. v0.7.0 adds `unknown_extensions`. v0.8.0 adds `grease_extensions`. v0.9.0 adds `grease_ciphers`. These keys keep their meaning:
`src_ip`, `src_port`, `dst_ip`, `dst_port`, `tls_version`, `sni`, `ja3`,
`ja3s`, `ja4`, `ja4s`, `matches`. New flow fields are additive, and the
fingerprints they accompany are unchanged.

### JSON flow fields

Every flow object has the same keys, in this order.

| Field | Type | Meaning |
| --- | --- | --- |
| `src_ip` | string | Client address |
| `src_port` | integer | Client port |
| `dst_ip` | string | Server address |
| `dst_port` | integer | Server port |
| `tls_version` | string or null | Negotiated version: the ServerHello choice, else the highest version the client offered. Example: `TLS 1.3` |
| `sni` | string or null | Server name exactly as the client sent it, not lowercased or stripped |
| `ja3` | string or null | JA3 of the ClientHello, 32 hex digits |
| `ja3s` | string or null | JA3S of the ServerHello, 32 hex digits |
| `ja4` | string or null | JA4 of the ClientHello, for example `t13d1510h2_8daaf6152771_42e4ae2b70ac` |
| `ja4s` | string or null | JA4S of the ServerHello, for example `t130200_1301_a56c5b993250` |
| `ja4x` | string or null | JA4X of the server certificate: `sha256(issuer)[:12]_sha256(subject)[:12]_sha256(extensions)[:12]`; `null` when the certificate is not visible (TLS 1.3) or absent |
| `duplicate_extensions` | array of integers | Extension types that appear more than once in the ClientHello; `[]` when none |
| `unknown_extensions` | array of integers | Extension types in the ClientHello that are not registered TLS extensions; `[]` when none |
| `grease_extensions` | array of integers | GREASE extension types in the ClientHello; `[]` when none |
| `grease_ciphers` | array of integers | GREASE cipher suite values in the ClientHello; `[]` when none |
| `ja4_o` | string or null | JA4 with ciphers and extensions in their original order; `null` without a ClientHello |
| `alpn` | string or null | ALPN protocol chosen by the server; if there is no ServerHello ALPN, the first protocol the client offered |
| `session_ticket_size` | integer or null | Session ticket size in bytes: from a clear NewSessionTicket, else from a non-empty ClientHello `session_ticket` extension |
| `syn_to_client_hello_ms` | number or null | Milliseconds between the client SYN and the first ClientHello byte, when both are in the capture; 3 decimals |
| `matches` | array | Known families that matched; `[]` without `--hashfile` |

### CSV output

`--format csv` writes one line per flow, plus a header line. The delimiter is
a comma and the line ending is `\n`. Missing values are empty fields, so a
spreadsheet imports them as blank cells.

```sh
tls-fingerprint pcap tests/pcaps/client_server.pcap --format csv
```

| Column | Type | Meaning |
| --- | --- | --- |
| `src_ip` | text | Client address |
| `src_port` | number | Client port |
| `dst_ip` | text | Server address |
| `dst_port` | number | Server port |
| `tls_version` | text | Negotiated version, for example `TLS 1.3` |
| `sni` | text | Server name as sent |
| `alpn` | text | ALPN protocol, chosen or first offered |
| `ja3` | text | JA3 hex digest |
| `ja3s` | text | JA3S hex digest |
| `ja4` | text | JA4 fingerprint |
| `ja4s` | text | JA4S fingerprint |
| `ja4x` | text | JA4X fingerprint of the server certificate |
| `session_ticket_size` | number | Session ticket size in bytes |
| `syn_to_client_hello_ms` | number | Handshake delay in milliseconds, 3 decimals |
| `families` | text | Matching families joined by `|`; empty without a match |

Example:

```text
src_ip,src_port,dst_ip,dst_port,tls_version,sni,alpn,ja3,ja3s,ja4,session_ticket_size,syn_to_client_hello_ms,families
10.0.0.10,50000,10.0.0.20,443,TLS 1.3,example.com,h2,e0cbeb7cfa2cd2806d3d1f9e8f99b7a5,fe475b69302a615dc799ca14fbee4f37,t13d1510h2_8daaf6152771_42e4ae2b70ac,t130200_1301_a56c5b993250,,,,
```

### Diff two captures

`tls-fingerprint diff a.pcap b.pcap` compares the fingerprints of two captures
and prints only what changed: JA3 added or removed, SNI added or removed, ALPN
added or removed. Exit code `0` when the two captures are identical, `1` when
there is at least one difference, `2` when a file cannot be read.

```sh
tls-fingerprint diff a.pcap b.pcap
```

```text
diff: a.pcap vs b.pcap
  ja3 added: e67617bd2828ec61c5938276a1cc5191
  sni added: fourth.test
  sni added: third.test
  sni removed: other.test
  alpn removed: http/1.1
```

```sh
tls-fingerprint diff a.pcap b.pcap --format json
```

```json
{
  "tool": "tls-fingerprint",
  "version": "0.9.0",
  "schema_version": 8,
  "a": "a.pcap",
  "b": "b.pcap",
  "identical": false,
  "ja3": {"added": ["e67617bd2828ec61c5938276a1cc5191"], "removed": []},
  "sni": {"added": ["fourth.test", "third.test"], "removed": ["other.test"]},
  "alpn": {"added": [], "removed": ["http/1.1"]}
}
```

The comparison is set-based: a fingerprint present in one capture and absent
from the other is reported. Flows are not paired between captures, so a
retransmitted ClientHello does not create a duplicate flow.

### Exit codes


| Code | Meaning |
| --- | --- |
| 0 | Done, no fingerprint matched the known-hashes file |
| 1 | Done, at least one flow matched |
| 2 | The capture or the known-hashes file cannot be read, or is corrupt |

Errors go to stderr and never print a Python traceback:

```text
$ tls-fingerprint pcap tests/pcaps/truncated.pcap
tls-fingerprint: error: tests/pcaps/truncated.pcap: truncated packet 1: record says 306 bytes, only 266 bytes are present
$ echo $?
2
```

Warnings go to stderr too, as `tls-fingerprint: warning: ...`. They do not
change the exit code. The pcapng reader warns about blocks it does not know,
packets on an undefined interface, and interfaces with a link type that the
tool cannot decode.

## How each fingerprint is computed

### JA3 (client)

MD5 over five comma-separated fields, then joined with `-`:

```
TLSVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats
```

`TLSVersion` is the version field of the ClientHello itself, not the record
version and not `supported_versions`, so a TLS 1.3 client still shows `771`.
Cipher suites, extension types, supported groups and point formats are
decimal numbers in the order they appear. GREASE values are removed.

### JA3S (server)

MD5 over `TLSVersion,Cipher,Extensions` from the ServerHello: the legacy
version field, the chosen cipher and the extension types in order. Following
the Salesforce definition, JA3S does not remove GREASE.

### JA4 (client)

Three parts joined with `_`, following the FoxIO definition:

```
t13d1510h2_8daaf6152771_42e4ae2b70ac
```

- Part a, readable: `t` (TLS over TCP), the version from `supported_versions`
  or the legacy field (`13`, `12`, `11`, `10`, `s3`), `d` if there is an SNI
  and `i` if not, the number of ciphers, the number of extensions (both
  zero-padded to two digits, both without GREASE), and the first and last
  character of the first ALPN value (`h2`, `h1`, `00` when there is none).
- Part b: SHA-256 of the cipher list as 4-digit lowercase hex values, sorted,
  GREASE removed, cut to 12 characters.
- Part c: SHA-256 of the extension list as 4-digit lowercase hex values,
  sorted, with SNI (`0000`) and ALPN (`0010`) removed and GREASE removed,
  then `_` and the signature algorithms in their original order; cut to 12
  characters.

Empty lists hash as `000000000000`, as the JA4 definition asks.

The tests check the official example from the JA4 specification:

```
t13d1516h2_8daaf6152771_e5627efa2ab1
```

## Known-hashes file

`hashes/known.yml` holds example entries with their source. One entry per
family fingerprint; an entry matches a flow only when every fingerprint it
declares matches:

```yaml
families:
  - family: Cobalt Strike Team Server (default profile)
    ja3s: ae4edc6faf64d08308082ad26be60767
    source: https://thedfirreport.com/...
    note: Default team server response to a beacon.

  - family: TrickBot
    ja3: 6734f37431670b3ab4292b8f60f29984
    ja3s: 623de93db17d313345d7ea481e7443cf
    source: https://engineering.salesforce.com/...
```

Allowed fields: `family` (required), `ja3`, `ja3s`, `ja4`, `source`, `note`.
At least one fingerprint field is required. The parser understands a small
YAML subset: `families:`, `- ` list items, `key: value` lines, `#` comments
and single or double quotes. No nested maps, anchors or block scalars.

## Development

```sh
python -m pip install -e ".[dev]"
ruff check .
ruff format --check .
mypy src
pytest --cov
```

CI runs the four commands on Python 3.10, 3.11 and 3.12, on ubuntu-22.04 and
ubuntu-24.04. Coverage must stay at 85 % or more.

The test corpus in `tests/pcaps/` is generated by `tests/tools/make_pcaps.py`
from `tests/pcap_builder.py`. Every byte is written by hand, no capture is
committed. `tests/test_corpus.py` fails if the files on disk differ from the
builder. One test builds a 50 MB capture at run time and fails if the run
takes 10 seconds or more.

## Limits

What this tool does not do, on purpose or not yet:

- **pcapng, supported part:** section header blocks (SHB), interface
  description blocks (IDB) with `if_tsresol`, enhanced packet blocks (EPB)
  and simple packet blocks (SPB). Each interface keeps its own link type, and
  several sections in one file are accepted. Not supported:
  - name resolution blocks (NRB), interface statistics blocks (ISB),
    decryption secrets blocks (DSB) and other options blocks are skipped with
    a warning;
  - the obsolete Packet Block (type 2) is skipped with a warning;
  - SPB packets have no timestamp in the format, so they get timestamp 0 and
    never produce `syn_to_client_hello_ms`;
  - IDB options other than `if_tsresol` are ignored, so the default
    microsecond resolution is used when it is absent.
- **Link types:** Ethernet (1), raw IP (101), Linux cooked SLL (113),
  IPv4 (228) and IPv6 (229). In a pcap, any other link type is an error. In a
  pcapng, an interface with another link type gets a warning and its packets
  are skipped. 802.1Q and 802.1ad VLAN tags are handled.
- **No IP fragment reassembly.** Fragmented packets are skipped.
- **No IPv6 extension headers.** A packet with a hop-by-hop, routing or
  fragment header is skipped.
- **TCP options are skipped, not parsed.** The data offset is honoured, so
  options such as timestamps or SACK do not break the payload.
- **Only the start of each direction is used.** Up to 16 KiB of each TCP
  direction, sorted by sequence number, so two, three or more segments out of
  order are joined. A gap in the middle stops the join. Sequence numbers that
  wrap around are not handled, and a capture that starts in the middle of a
  stream loses that flow.
- **TLS must start at the first payload byte.** STARTTLS (SMTP, IMAP, FTP),
  HTTP `CONNECT` tunnels and proxies with a leading plaintext exchange are not
  handled.
- **No QUIC and no DTLS.** UDP payloads are not parsed at all. JA4 for QUIC
  (`q...`) and DTLS (`d...`) is not produced.
- **No decryption.** After the ServerHello everything is encrypted, so
  certificates, EncryptedExtensions and application data are not parsed. Only
  the first ClientHello and the first ServerHello of each direction are used.
  A TLS 1.3 NewSessionTicket is encrypted, so `session_ticket_size` is then
  `null` unless the ClientHello carried a resumption ticket.
- **No SSLv2 ClientHello.** Only TLS 1.0 to 1.3 record and handshake framing.
- **TLS 1.3 HelloRetryRequest** is a ServerHello with a special random; if it
  comes first, its JA3S and version are reported.
- **SNI is reported as sent.** It is not lowercased, trimmed or converted to
  an IDN form. A non-UTF-8 host name is decoded with replacement characters.
- **A capture without TLS is not an error.** The result is `flows: 0` and
  `no TLS flows found`, exit 0.
- **A truncated file is an error.** A capture that ends in the middle of a
  record, a pcapng block or a block body exits 2; a cut tail is common in real
  captures, so trim it or accept the error.
- **The whole file is read into memory.** Fine for capture files of a few
  hundred megabytes, not for very large ones.
- **Fingerprints are exact string hashes.** No fuzzy matching, no masking of
  extension order, no automatic grouping of similar fingerprints.
- **A match is a lead, not a verdict.** JA3 is easy to imitate and legitimate
  software shares fingerprints with malware; combine it with other evidence.

## Publicar una versión

1. Update the version in `pyproject.toml` and `src/tls_fingerprint/__init__.py`.
2. Add a section to `CHANGELOG.md`.
3. Commit and push to `main`.
4. Create and push a tag: `git tag v0.2.0 && git push origin v0.2.0`.
5. The `release.yml` workflow checks that the tag matches `pyproject.toml`,
   builds wheel and sdist, and uploads them to the GitHub release.

## License


MIT. See [LICENSE](LICENSE).

- **JA4S is a server-response fingerprint, not an identity.** It changes with
  the negotiated version, cipher, extension set and ALPN, so a server that
  offers a different certificate chain or configuration can change its JA4S.
  It does not see the certificate, the HTTP layer or the application payload,
  and it cannot prove who runs the server.
