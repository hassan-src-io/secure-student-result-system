"""Check a result sheet offline, as a student or an employer would.

    python verify_sheet.py result_sheet_s.ahmed.json --public-key signing_public.pem

Needs only the sheet and the public key: no login, server or private key.
"""

import argparse
import json
import sys
from pathlib import Path

import security
from client import KEYS, show_sheet


def no_duplicates(pairs):
    """A repeated key could show a reader one mark and the program another."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("repeated field")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("sheet", type=Path)
    parser.add_argument("--public-key", type=Path, default=KEYS / security.SIGNING_PUBLIC)
    args = parser.parse_args()
    try:
        public_key = security.load_public_key(args.public_key)
    except (OSError, ValueError) as exc:
        sys.exit(f"Cannot read the public key: {exc}")
    try:
        text = args.sheet.read_text(encoding="utf-8")
    except OSError as exc:
        sys.exit(f"Cannot read the sheet: {exc}")
    try:
        sheet = json.loads(text, object_pairs_hook=no_duplicates)
    except (ValueError, RecursionError):
        sheet = None
    if not security.verify_sheet(sheet, public_key):
        sys.exit("INVALID: this sheet was changed or was not signed by the university.")
    show_sheet(sheet["payload"])
    print("\nVALID: signed by the university and unchanged.")


if __name__ == "__main__":
    main()
