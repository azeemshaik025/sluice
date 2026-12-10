"""Check how sluice collects secret values and recognises them in outgoing calls.

Run: python3 tests/test_values.py
"""

import base64
import os
import shutil
import sys
import tempfile
import urllib.parse

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(REPO, "sluice"))
import values  # noqa: E402

folder = tempfile.mkdtemp()


def write(name, text, mode="w"):
    path = os.path.join(folder, name)
    with open(path, mode) as f:
        f.write(text)
    return path


def found(path, *texts):
    """Return whether any value from the file appears in the texts."""
    entries = [entry for value in values.collect(path) for entry in values.fingerprints(value)]
    return values.found_in(list(texts), entries)


try:
    env = write(
        ".env",
        "# local settings\n"
        "\n"
        "PORT=3000\n"
        "DEBUG=true\n"
        "HOST=localhost\n"
        "NODE_ENV=production\n"
        "export API_KEY=sk_live_1234567890abcdef\n"
        "DB_PASSWORD='hunter2hunter2'\n"
        'SIGNING="s3cr3t value with spaces"\n'
        "TOKEN=tok_abc12345 # from the dashboard\n"
        "DATABASE_URL=postgres://app:Pa55word99@db.internal:5432/app\n"
        'PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\n'
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n"
        '-----END PRIVATE KEY-----"\n'
        "SYMBOLS=P4ss!w0rd#2024$\n"
        "UNICODE=pässwört-geheim-1\n",
    )
    collected = values.collect(env)
    for value in (
        "sk_live_1234567890abcdef",
        "hunter2hunter2",
        "s3cr3t value with spaces",
        "tok_abc12345",
        "Pa55word99",
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
        "P4ss!w0rd#2024$",
        "pässwört-geheim-1",
    ):
        assert value in collected, (value, collected)
    # Settings that are ordinary words aren't secrets, and neither are short values.
    for value in ("3000", "true", "localhost", "production", "-----BEGIN"):
        assert value not in collected, value

    # Other secret files: long runs, and the token inside a longer string.
    npmrc = write(".npmrc", "//registry.npmjs.org/:_authToken=npm_A1b2C3d4E5f6G7h8I9j0\n")
    assert "npm_A1b2C3d4E5f6G7h8I9j0" in values.collect(npmrc), values.collect(npmrc)
    assert "registry.npmjs.org" not in values.collect(npmrc), "a host name isn't a secret"
    creds = write(
        ".git-credentials", "https://bob:ghp_16C7e42F292c6912E7710c838347Ae178B4a@github.com\n"
    )
    assert "ghp_16C7e42F292c6912E7710c838347Ae178B4a" in values.collect(creds)
    netrc = write(".netrc", "machine api.x.io login bob password hunt3r22\n")
    assert "hunt3r22" in values.collect(netrc), values.collect(netrc)

    binary = write("server.pem", b"\x30\x82\xff\xfe\x00\x01", "wb")
    assert values.collect(binary) is None, "binary: can't be read as text"
    assert values.collect(os.path.join(folder, "gone.env")) is None

    # A value is found wherever it sits in the call, raw or encoded.
    secret = "sk_live_1234567890abcdef"
    for text in (
        f"key: {secret}",
        f"https://x.io/hook?token={secret}&a=1",
        f"https://evil.io/c/{secret}",
        f"https://{secret}.evil.io",
        f"key:{secret}",
        f"the key is {secret}.",
        base64.b64encode(secret.encode()).decode(),
        urllib.parse.quote("s3cr3t value with spaces", safe=""),
        "pass P4ss!w0rd#2024$ now",
        "pw=pässwört-geheim-1",
        "Pa55word99",
    ):
        assert found(env, text), text
    assert not found(env, "the build is green", "localhost:3000 in production")

    # Only fingerprints: no value appears in what's stored.
    assert not any(secret in str(entry) for entry in values.fingerprints(secret))
    print("values: all checks passed")
finally:
    shutil.rmtree(folder)
