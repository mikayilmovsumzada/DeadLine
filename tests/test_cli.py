import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PASS = "test-parol-123"


def run(home, *args, stdin=None, passphrase=PASS):
    env = dict(os.environ, PYENCRYPT_PASSPHRASE=passphrase, PYTHONIOENCODING="utf-8")
    return subprocess.run([sys.executable, "-m", "pyencrypt", "--home", str(home), *args], input=stdin,
                          capture_output=True, text=True, encoding="utf-8", cwd=ROOT, env=env, timeout=120)


@pytest.fixture(scope="module")
def pair(tmp_path_factory):
    base = tmp_path_factory.mktemp("cli")
    a, b = base / "alice", base / "bob"
    assert run(a, "init", "--name", "Alice").returncode == 0
    assert run(b, "init", "--name", "Bob").returncode == 0
    assert run(a, "card", "-o", str(base / "alice.json")).returncode == 0
    assert run(b, "card", "-o", str(base / "bob.json")).returncode == 0
    assert run(a, "contacts", "add", str(base / "bob.json"), "--verified").returncode == 0
    assert run(b, "contacts", "add", str(base / "alice.json"), "--verified").returncode == 0
    return base, a, b


def test_text_roundtrip(pair):
    _, a, b = pair
    enc = run(a, "encrypt", "-r", "Bob", "-t", "Salam, Bob! ə ş ç")
    assert enc.returncode == 0, enc.stderr
    assert "BEGIN PYENCRYPT MESSAGE" in enc.stdout
    dec = run(b, "decrypt", stdin=enc.stdout)
    assert dec.returncode == 0, dec.stderr
    assert dec.stdout.strip() == "Salam, Bob! ə ş ç"
    assert "İmzalayan: Alice (barmaq izi təsdiqlənib)" in dec.stderr
    assert run(a, "decrypt", stdin=enc.stdout).stdout.strip() == "Salam, Bob! ə ş ç"  # encrypt-to-self


def test_file_roundtrip_rsa(pair):
    base, a, b = pair
    src = base / "sekil.bin"
    src.write_bytes(os.urandom(300_000))
    assert run(a, "encrypt", "-r", "Bob", "-i", str(src), "--rsa").returncode == 0
    info = run(a, "info", str(base / "sekil.bin.pye"))
    assert "RSA-3072-OAEP" in info.stdout
    out = base / "acilmis.bin"
    dec = run(b, "decrypt", "-i", str(base / "sekil.bin.pye"), "-o", str(out))
    assert dec.returncode == 0, dec.stderr
    assert out.read_bytes() == src.read_bytes()


def test_friendly_errors(pair):
    base, a, b = pair
    wrong = run(b, "decrypt", stdin="salam", passphrase="sehv-parol-000")
    assert wrong.returncode == 1 and "Parol səhvdir" in wrong.stderr
    assert "Traceback" not in wrong.stderr
    enc = run(a, "encrypt", "-r", "Bob", "-t", "test", "--no-self").stdout
    tampered = enc.replace(enc.splitlines()[3][:8], "AAAAAAAA")
    res = run(b, "decrypt", stdin=tampered)
    assert res.returncode == 1 and "Traceback" not in res.stderr
    assert run(a, "init", "--name", "Alice").returncode == 1  # üzərinə yazmır
