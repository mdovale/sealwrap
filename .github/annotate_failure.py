"""Publish the pytest failure as one check annotation.

GitHub keeps only a few annotations per step, so the traceback has to be a
single message. Newlines are encoded the way workflow commands expect.
"""

import pathlib
import sys

text = pathlib.Path("pytest-out.txt").read_text(errors="replace")
start = text.find("FAILURES")
if start < 0:
    start = text.rfind("=== ERRORS")
chunk = text[start:] if start >= 0 else text[-12000:]
chunk = chunk[:12000]
safe = chunk.replace("%", "%25").replace("\r", "").replace("\n", "%0A")
print("::error::" + safe)
sys.exit(0)
