# AGENTS.md

`tls-fingerprint` computes JA3, JA3S and JA4 TLS fingerprints from pcap files,
in pure Python, and labels flows that match a known-hashes file.

## Hard rules

- No runtime dependencies. Only the standard library. `pytest`, `pytest-cov`,
  `ruff` and `mypy` are dev tools; never import them from `src/`.
- Keep `src/` typed: `mypy src` runs in strict mode.
- Never print a traceback to the user. Raise a `TlsFingerprintError` subclass
  and let `cli.main` turn it into `tls-fingerprint: error: ...` with exit 2.
- Exit codes are part of the contract: 0 no match, 1 match, 2 error.

## Layout

- `src/tls_fingerprint/pcap.py` — pcap and pcapng reader (both byte orders).
- `src/tls_fingerprint/frames.py` — Ethernet / SLL / raw IP / IPv4 / IPv6 / TCP.
- `src/tls_fingerprint/tls.py` — TLS records, ClientHello, ServerHello.
- `src/tls_fingerprint/fingerprints.py` — JA3, JA3S, JA4.
- `src/tls_fingerprint/flows.py` — stream reassembly and flow objects.
- `src/tls_fingerprint/hashfile.py` — known-hashes loader and matcher.
- `src/tls_fingerprint/cli.py` — argument parsing and output.

## Commands

```sh
python -m pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy src && pytest --cov
```

## Test corpus

`tests/pcaps/*.pcap` and `tests/pcaps/*.pcapng` are generated, never captured:
`python tests/tools/make_pcaps.py` rewrites it, and `tests/test_corpus.py`
fails if the committed files differ from the builder. Add a new case by
editing `tests/pcap_builder.py::build_all`, then rerun the generator.

Expected fingerprints are hard-coded in the tests. If a change moves a
fingerprint, that is a bug: fix the code, do not update the constants.

## Style

- Line length 100, formatted with `ruff format`.
- Comments and docs in English, short and factual.
- Update `README.md` when behaviour, output or limits change.
