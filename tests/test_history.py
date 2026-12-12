import pytest

from pyencrypt import history
from pyencrypt.container import encrypt_bytes
from pyencrypt.errors import PyEncryptError
from pyencrypt.keys import Identity


@pytest.fixture(scope="module")
def ids():
    return Identity.generate("Alice"), Identity.generate("Mallory")


SAMPLE = {"Bob": [(True, "Salam Bob", 1765600000), (False, "Salam, necəsən? 🙂", 1765600060)],
          "Leyla": [(False, "Sabah görüşək", 1765600120)]}


def test_encrypted_roundtrip(tmp_path, ids):
    a, _ = ids
    path = tmp_path / "chat.pye"
    history.save_encrypted(path, a, SAMPLE)
    raw = path.read_bytes()
    assert b"Salam" not in raw and "necəsən".encode() not in raw  # diskdə açıq mətn yoxdur
    assert history.load(path, a) == SAMPLE


def test_other_identity_cannot_open(tmp_path, ids):
    a, m = ids
    path = tmp_path / "chat.pye"
    history.save_encrypted(path, a, SAMPLE)
    with pytest.raises(PyEncryptError):
        history.load(path, m)


def test_forged_history_rejected(tmp_path, ids):
    """Mallory Alice-in açıq kartı ilə saxta keçmiş düzəldir: Alice açar, amma imza Alice-in deyil."""
    a, m = ids
    fake = history.to_json("Alice", {"Bob": [(False, "Pulu bu hesaba köçür", 1765600000)]})
    path = tmp_path / "fake.pye"
    path.write_bytes(encrypt_bytes(fake, [a.card], signer=m))
    with pytest.raises(PyEncryptError):
        history.load(path, a)
    path.write_bytes(encrypt_bytes(fake, [a.card]))  # imzasız
    with pytest.raises(PyEncryptError):
        history.load(path, a)


def test_text_export(tmp_path):
    path = tmp_path / "chat.txt"
    history.save_text(path, "Alice", SAMPLE)
    text = path.read_text(encoding="utf-8")
    assert "=== Bob ===" in text and "Alice: Salam Bob" in text and "Bob: Salam, necəsən? 🙂" in text


def test_merge_deduplicates_and_sorts():
    current = {"Bob": [(False, "Salam, necəsən? 🙂", 1765600060), (True, "yeni", 1765609999)]}
    added = history.merge(current, SAMPLE)
    assert added == 2
    assert [t for _, t, _ in current["Bob"]] == ["Salam Bob", "Salam, necəsən? 🙂", "yeni"]
    assert history.merge(current, SAMPLE) == 0
