"""Secret values: collect them from a secret file, fingerprint them, find them in a call.

Only fingerprints are kept, never the values: for each form of a value (raw, base64,
URL-encoded) its length, the SHA-256 of its first MIN_LENGTH characters, and the SHA-256 of
the whole. A call is scanned window by window, so a value counts wherever it sits.
"""

import base64
import hashlib
import os
import re
import urllib.parse

MIN_LENGTH = 8
LONG_RUN = 16
PASSPHRASE = 24
MAX_BYTES = 1_000_000
# ponytail: a call's text beyond this is not scanned; raise it if calls carry bigger payloads.
MAX_SCAN = 200_000
RUN = re.compile(r"[A-Za-z0-9+/=_.:@%-]+")
PIECE = re.compile(r"[^=:@/]+")
ENV_LINE = re.compile(r"^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.]*\s*=\s*(.*)$")
NETRC_PASSWORD = re.compile(r"\bpassword\s+(\S+)")


def collect(path):
    """Return the secret values in a file, or None if it can't be read as text."""
    try:
        with open(path, "rb") as f:
            text = f.read(MAX_BYTES).decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    name = os.path.basename(path)
    if name == ".env" or name.startswith(".env."):
        raw = env_values(text)
    else:
        raw = [run for run in RUN.findall(text) if len(run) >= LONG_RUN]
        raw += NETRC_PASSWORD.findall(text)
    found = []
    # A token inside a URL or a key=value string also counts on its own.
    for value in raw:
        for candidate in [value] + PIECE.findall(value):
            if looks_secret(candidate) and candidate not in found:
                found.append(candidate)
    return found


def looks_secret(text):
    """Return True for text shaped like a key or password.

    Settings like 3000, localhost, production or a host name aren't: a secret has a digit or a
    symbol other than "." and "-", or is a passphrase of PASSPHRASE characters or more.
    """
    if len(text) < MIN_LENGTH:
        return False
    marked = any(not c.isalpha() and c not in ".-" for c in text)
    return marked and any(c.isalpha() for c in text) or len(text) >= PASSPHRASE


def env_values(text):
    """Return each value in a .env file, joining a quoted value that spans several lines."""
    lines, found = text.splitlines(), []
    while lines:
        match = ENV_LINE.match(lines.pop(0))
        if not match:
            continue
        raw = match.group(1).strip()
        quote = raw[:1]
        if quote in ("'", '"') and raw.count(quote) == 1:
            parts = [raw[1:]]
            while lines and quote not in lines[0]:
                parts.append(lines.pop(0))
            if lines:
                parts.append(lines.pop(0).split(quote, 1)[0])
            value = "\n".join(parts)
            found += [value] + [run for run in RUN.findall(value) if len(run) >= LONG_RUN]
        elif quote in ("'", '"'):
            found.append(raw[1:].split(quote, 1)[0])
        else:
            found.append(raw.split(" #", 1)[0].strip())
    return found


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def fingerprints(value):
    """Return [prefix digest, length, digest] for the value raw, base64- and URL-encoded."""
    forms = {value, base64.b64encode(value.encode()).decode(), urllib.parse.quote(value, safe="")}
    return [[digest(form[:MIN_LENGTH]), len(form), digest(form)] for form in sorted(forms)]


def found_in(texts, entries):
    """Return True if any stored value appears anywhere in the texts."""
    by_prefix = {}
    for prefix, length, whole in entries:
        by_prefix.setdefault(prefix, []).append((length, whole))
    for text in texts:
        text = text[:MAX_SCAN]
        for start in range(len(text) - MIN_LENGTH + 1):
            for length, whole in by_prefix.get(digest(text[start : start + MIN_LENGTH]), ()):
                if digest(text[start : start + length]) == whole:
                    return True
    return False
