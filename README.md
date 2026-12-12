# tls-fingerprint

JA3, JA3S and JA4 TLS fingerprints from pcap files in pure Python, with C2
family matching.

The tool reads a classic pcap file, finds every TLS handshake, and prints the
client and server fingerprints of each conversation. Optionally it compares
them with a list of known fingerprints and names the matching family.

- No dependencies. Python 3.10 or newer, standard library only.
- Own pcap parser, both byte orders.
- Own ClientHello and ServerHello parser.
- Stable text and JSON output, useful exit codes.
- Test corpus of hand-built pcaps and exact expected fingerprints.

## Install

```sh
python -m pip install .
# or, for development
python -m pip install -e ".[dev]"
```

## Usage

```
tls-fingerprint pcap <file.pcap> [--format text|json] [--hashfile hashes/known.yml]
```

```sh
tls-fingerprint pcap capture.pcap
tls-fingerprint pcap capture.pcap --format json
tls-fingerprint pcap capture.pcap --hashfile hashes/known.yml
```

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
  match: Example family (demo) (via ja3, ja4)
```

`-` means the value is not available for that flow: a ServerHello-only flow
has no JA3 and no JA4, a ClientHello-only flow has no JA3S.

### Example: JSON output

```sh
tls-fingerprint pcap tests/pcaps/client_server.pcap --format json --hashfile hashes/known.yml
```

```json
{
  "tool": "tls-fingerprint",
  "version": "0.1.0",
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

Every flow object always has the same ten keys, in that order. `sni` is
`null` when the client sent no server name. `matches` is `[]` without
`--hashfile`, and `fields` lists which fingerprints matched.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Done, no fingerprint matched the known-hashes file |
| 1 | Done, at least one flow matched |
| 2 | The pcap or the known-hashes file cannot be read, or is corrupt |

Errors go to stderr and never print a Python traceback:

```text
$ tls-fingerprint pcap tests/pcaps/truncated.pcap
tls-fingerprint: error: tests/pcaps/truncated.pcap: truncated packet 1: record says 306 bytes, only 266 bytes are present
$ echo $?
2
```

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
- Part c: SHA-256 of the extension list as 4-digit hex values, sorted, with
  SNI (`0000`) and ALPN (`0010`) removed and GREASE removed, then `_` and the
  signature algorithms in their original order; cut to 12 characters.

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
builder.

## Limits

What this tool does not do, on purpose or not yet:

- **pcapng is not supported.** The classic pcap format is required; the tool
  says so and exits 2. Convert with `editcap -F pcap in.pcapng out.pcap`.
- **Link types:** Ethernet (1), raw IP (101), Linux cooked SLL (113),
  IPv4 (228) and IPv6 (229). Any other link type is an error, not a silent
  skip. 802.1Q and 802.1ad VLAN tags are handled.
- **No IP fragment reassembly.** Fragmented packets are skipped.
- **No IPv6 extension headers.** A packet with a hop-by-hop, routing or
  fragment header is skipped.
- **Only the start of each direction is used.** Up to 16 KiB of each TCP
  direction, reassembled in sequence order; duplicate and out-of-order
  segments are handled, but a capture that starts in the middle of a stream
  loses that flow.
- **TLS must start at the first payload byte.** STARTTLS (SMTP, IMAP, FTP),
  HTTP `CONNECT` tunnels and proxies with a leading plaintext exchange are not
  handled.
- **No QUIC and no DTLS.** UDP payloads are not parsed at all. JA4 for QUIC
  (`q...`) and DTLS (`d...`) is not produced.
- **No decryption.** After the ServerHello everything is encrypted, so
  certificates, EncryptedExtensions and application data are not parsed. Only
  the first ClientHello and the first ServerHello of each direction are used.
- **No SSLv2 ClientHello.** Only TLS 1.0 to 1.3 record and handshake framing.
- **TLS 1.3 HelloRetryRequest** is a ServerHello with a special random; if it
  comes first, its JA3S and version are reported.
- **A pcap without TLS is not an error.** The result is `flows: 0` and
  `no TLS flows found`, exit 0.
- **A truncated file is an error.** A pcap that ends in the middle of a record
  header or record body exits 2; a cut tail is common in real captures, so
  trim it or accept the error.
- **The whole file is read into memory.** Fine for capture files of a few
  hundred megabytes, not for very large ones.
- **Fingerprints are exact string hashes.** No fuzzy matching, no masking of
  extension order, no automatic grouping of similar fingerprints.
- **A match is a lead, not a verdict.** JA3 is easy to imitate and legitimate
  software shares fingerprints with malware; combine it with other evidence.

## License

MIT. See [LICENSE](LICENSE).
