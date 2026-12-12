"""Write the test corpus into tests/pcaps/.

Run it from the repository root:

    python tests/tools/make_pcaps.py

The output is deterministic; tests/test_corpus.py checks the committed files
byte for byte against this builder.
"""

from __future__ import annotations

import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TESTS_DIR))

from pcap_builder import build_all  # noqa: E402

PCAPS_DIR = TESTS_DIR / "pcaps"


def main() -> int:
    PCAPS_DIR.mkdir(parents=True, exist_ok=True)
    for name, data in sorted(build_all().items()):
        target = PCAPS_DIR / name
        target.write_bytes(data)
        print(f"wrote {target.relative_to(TESTS_DIR.parent)} ({len(data)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
