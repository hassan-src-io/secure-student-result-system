"""Simulated phone: shows one-time codes as the server 'sends' them.

Run it in a separate console on the server machine: python otp_viewer.py
"""

import argparse
import time
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
parser.add_argument("--data", type=Path, default=Path(__file__).resolve().parent / "data")
outbox = parser.parse_args().data / "otp_outbox.txt"

print("Waiting for one-time codes. Press Ctrl+C to stop.", flush=True)
position = outbox.stat().st_size if outbox.exists() else 0
try:
    while True:
        if outbox.exists():
            with open(outbox, encoding="utf-8") as file:
                file.seek(position)
                if text := file.read():
                    print(text, end="", flush=True)
                position = file.tell()
        time.sleep(0.5)
except KeyboardInterrupt:
    pass
