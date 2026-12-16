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
  "version": "0.10.0",
  "schema_version": 8,
  "pcap": "tests/pcaps/client_server.pcap",
  "flows": [
    {
      "src_ip": "10.0.0.10",
      "src_port": 50000,
      "dst_ip": "10.0.0.20",
      "dst_port": 443,
      "tls_version": "TLS 1.3",
      "sni": "exam