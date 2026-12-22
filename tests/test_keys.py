import json

import pytest

from pyencrypt.errors import FormatError, KeyExistsError, PyEncryptError, WrongPassphrase
from pyencrypt.keys import Contact, ContactBook, Identity, safe_name

PASS = "duzgun-parol-123"


@pytest.fixture(scope="module")
def ident():
    return Identity.generate("Mikayıl")


def test_save_load_roundtrip(tmp_path, ident):
    ident.save(tmp_path, PASS)
    loaded = Identity.load(tmp_path, PASS)
    assert loaded.card.fingerprint() == ident.card.fingerprint()
    assert loaded.name == "Mikayıl"


def test_private_keys_are_encrypted_on_disk(tmp_path, ident):
    ident.save(tmp_path, PASS)
    text = (tmp_path / "identity.json").read_text(encoding="utf-8")
    data = json.loads(text)
    assert data["format"] == "pyencrypt-identity-v2" and data["kdf"]["name"] == "scrypt"
    assert data["kdf"]["n"] >= 2 ** 17
    assert "PRIVATE KEY" not in text


def test_old_v1_identity_is_upgraded(tmp_path, ident):
    from cryptography.hazmat.primitives import serialization
    enc = serialization.BestAvailableEncryption(PASS.encode())

    def pem(key):
        return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc).decode()

    (tmp_path / "identity.json").write_text(json.dumps({
        "format": "pyencrypt-identity-v1", "name": ident.name, "rsa": pem(ident.rsa_private),
        "ed25519": pem(ident.ed_private), "x25519": pem(ident.x_private)}), encoding="utf-8")
    with pytest.raises(WrongPassphrase):
        Identity.load(tmp_path, "sehv-parol-123")
    loaded = Identity.load(tmp_path, PASS)
    assert loaded.card.fingerprint() == ident.card.fingerprint()
    assert json.loads((tmp_path / "identity.json").read_text(encoding="utf-8"))["format"] == "pyencrypt-identity-v2"
    assert Identity.load(tmp_path, PASS).card.fingerprint() == ident.card.fingerprint()


def test_tampered_identity_rejected(tmp_path, ident):
    ident.save(tmp_path, PASS)
    path = tmp_path / "identity.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["kdf"]["n"] = 2 ** 30   # DoS cəhdi: çox böyük parametr
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(PyEncryptError):
        Identity.load(tmp_path, PASS)


def test_wrong_passphrase(tmp_path, ident):
    ident.save(tmp_path, PASS)
    with pytest.raises(WrongPassphrase):
        Identity.load(tmp_path, "sehv-parol-123")


def test_short_passphrase_rejected(tmp_path, ident):
    with pytest.raises(PyEncryptError):
        ident.save(tmp_path, "qisa")


def test_no_silent_overwrite(tmp_path, ident):
    ident.save(tmp_path, PASS)
    with pytest.raises(KeyExistsError):
        Identity.generate("Yeni").save(tmp_path, PASS)
    assert Identity.load(tmp_path, PASS).card.fingerprint() == ident.card.fingerprint()


def test_card_roundtrip_and_fingerprint_format(ident):
    card = Contact.from_json(ident.card.to_json())
    assert card.fingerprint_bytes() == ident.card.fingerprint_bytes()
    groups = card.fingerprint().split()
    assert len(groups) == 8 and all(len(g) == 4 for g in groups)


def test_fingerprint_changes_with_any_key(ident):
    other = Identity.generate("Mikayıl")
    assert other.card.fingerprint() != ident.card.fingerprint()


def test_bad_cards_rejected():
    with pytest.raises(FormatError):
        Contact.from_json("{}")
    with pytest.raises(FormatError):
        Contact.from_json("not json")
    data = Identity.generate("x").card.to_dict()
    data["ed25519"] = "AAAA"
    with pytest.raises(FormatError):
        Contact.from_dict(data)


def test_contact_book_and_mitm_warning(tmp_path):
    book = ContactBook(tmp_path)
    kamran = Identity.generate("Kamran").card
    book.add(kamran)
    assert not book.is_verified(kamran)
    book.set_verified("Kamran")
    assert book.is_verified(kamran)
    impostor = Identity.generate("Kamran").card
    with pytest.raises(PyEncryptError, match="FƏRQLİDİR"):
        book.add(impostor)
    assert book.find_by_key_id(kamran.key_id).name == "Kamran"
    assert book.find_by_relay_id(kamran.relay_id) is not None


def test_verified_flag_does_not_transfer_to_replaced_key(tmp_path):
    book = ContactBook(tmp_path)
    real = Identity.generate("Kamran").card
    book.add(real, verified=True)
    path = tmp_path / "contacts" / "Kamran.json"
    fake = Identity.generate("Kamran").card.to_dict()
    fake["verified"] = True
    path.write_text(json.dumps(fake), encoding="utf-8")
    assert not book.is_verified(real)


@pytest.mark.parametrize("raw,expected", [("Kamran", "Kamran"), ("../../etc/passwd", "etc_passwd"),
                                          ("Ayxan Məmmədov", "Ayxan_Məmmədov"), ("C:\\x", "C_x")])
def test_safe_name(raw, expected):
    assert safe_name(raw) == expected


def test_safe_name_rejects_empty():
    with pytest.raises(PyEncryptError):
        safe_name("../..")


def test_card_borrowing_signing_key_is_rejected(tmp_path):
    alice, other = Identity.generate("Alice"), Identity.generate("Aaron")
    fake = Contact("Aaron", other.card.rsa_public, alice.card.ed_public, other.card.x_public)
    book = ContactBook(tmp_path / "1")
    book.add(alice.card, verified=True)
    with pytest.raises(PyEncryptError):
        book.add(fake)
    book = ContactBook(tmp_path / "2")  # saxta kart əvvəl gəlibsə, əsl kart əlavə olunmur, xəbərdarlıq çıxır
    book.add(fake)
    with pytest.raises(PyEncryptError):
        book.add(alice.card)


def test_ambiguous_signer_in_old_contact_book(tmp_path):
    alice, other = Identity.generate("Alice"), Identity.generate("Aaron")
    fake = Contact("Aaron", other.card.rsa_public, alice.card.ed_public, other.card.x_public)
    book = ContactBook(tmp_path)
    book.add(alice.card)
    (book.dir / "Aaron.json").write_text(fake.to_json(), encoding="utf-8")  # köhnə versiyanın əlavə etdiyi
    assert book.find_by_ed(alice.card.ed_raw()) is None
    book.set_verified("Alice")
    assert book.find_by_ed(alice.card.ed_raw()).name == "Alice"


def test_reimport_keeps_verification(tmp_path):
    alice = Identity.generate("Alice")
    book = ContactBook(tmp_path)
    book.add(alice.card, verified=True)
    book.add(alice.card)
    assert book.is_verified(alice.card)
