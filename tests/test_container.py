import io
import struct

import pytest

from pyencrypt.container import (ALG_RSA, ALG_X25519, armor, decrypt_bytes, decrypt_file, decrypt_text,
                                 dearmor, encrypt_bytes, encrypt_file, encrypt_text, peek_info)
from pyencrypt.errors import DecryptionError, FormatError, NotARecipient
from pyencrypt.keys import ContactBook, Identity

ALGS = [ALG_X25519, ALG_RSA]


@pytest.fixture(scope="module")
def alice():
    return Identity.generate("Alice")


@pytest.fixture(scope="module")
def bob():
    return Identity.generate("Bob")


@pytest.fixture(scope="module")
def eve():
    return Identity.generate("Eve")


@pytest.mark.parametrize("alg", ALGS)
@pytest.mark.parametrize("data", [b"", b"x", "Salam, necəsən? ə ğ ı ö ş ç ü".encode(), bytes(range(256)) * 1000],
                         ids=["bos", "bir-bayt", "azerbaycanca", "boyuk"])
def test_roundtrip(alice, bob, alg, data):
    blob = encrypt_bytes(data, [bob.card], alg=alg, signer=alice, chunk_size=4096)
    plain, result = decrypt_bytes(blob, bob)
    assert plain == data
    assert result.signed and result.signer_key == alice.card.ed_raw()


@pytest.mark.parametrize("size", [0, 4095, 4096, 4097, 3 * 4096])
def test_chunk_boundaries(alice, bob, size):
    data = b"a" * size
    for signer in (None, alice):
        blob = encrypt_bytes(data, [bob.card], signer=signer, chunk_size=4096)
        assert decrypt_bytes(blob, bob)[0] == data


def test_ciphertext_is_random_and_hides_plaintext(bob):
    msg = b"gizli mesaj gizli mesaj"
    a, b = encrypt_bytes(msg, [bob.card]), encrypt_bytes(msg, [bob.card])
    assert a != b
    assert msg not in a


def test_multiple_recipients_and_encrypt_to_self(alice, bob):
    blob = encrypt_bytes(b"hamiya", [bob.card, alice.card], signer=alice)
    assert decrypt_bytes(blob, bob)[0] == b"hamiya"
    assert decrypt_bytes(blob, alice)[0] == b"hamiya"


def test_not_a_recipient(alice, bob, eve):
    blob = encrypt_bytes(b"x", [bob.card], signer=alice)
    with pytest.raises(NotARecipient):
        decrypt_bytes(blob, eve)


def test_forged_key_id_still_fails(bob, eve):
    """Eve başlıqda key_id-ni özününkü ilə əvəz etsə də, açarı aça bilməz."""
    blob = bytearray(encrypt_bytes(b"x", [bob.card]))
    blob[8:16] = eve.card.key_id
    with pytest.raises(DecryptionError):
        decrypt_bytes(bytes(blob), eve)


@pytest.mark.parametrize("alg", ALGS)
def test_any_bit_flip_is_detected(alice, bob, alg):
    blob = encrypt_bytes(b"pul kocur: 100 AZN" * 50, [bob.card], alg=alg, signer=alice, chunk_size=256)
    for pos in range(4, len(blob), max(1, len(blob) // 60)):
        tampered = bytearray(blob)
        tampered[pos] ^= 0x01
        with pytest.raises((DecryptionError, FormatError, NotARecipient)):
            decrypt_bytes(bytes(tampered), bob)


def _chunks(blob: bytes, header_len: int):
    pos, chunks = header_len, []
    while pos < len(blob):
        (n,) = struct.unpack(">I", blob[pos:pos + 4])
        chunks.append(blob[pos:pos + 4 + n])
        pos += 4 + n
    return blob[:header_len], chunks


def _header_len(blob: bytes) -> int:
    src = io.BytesIO(blob)
    peek_info(src)
    return src.tell()


@pytest.mark.parametrize("signed", [False, True])
def test_truncation_reorder_and_append_detected(alice, bob, signed):
    blob = encrypt_bytes(b"0123456789" * 100, [bob.card], signer=alice if signed else None, chunk_size=100)
    header, chunks = _chunks(blob, _header_len(blob))
    assert len(chunks) > 3
    attacks = {
        "son hissə silinib": header + b"".join(chunks[:-1]),
        "hissələrin yeri dəyişib": header + chunks[1] + chunks[0] + b"".join(chunks[2:]),
        "hissə təkrarlanıb": header + chunks[0] + b"".join(chunks),
        "artıq hissə": blob + chunks[1],
        "yalnız başlıq": header,
    }
    for name, forged in attacks.items():
        with pytest.raises(DecryptionError):
            decrypt_bytes(forged, bob)


def test_stripped_signature_detected(alice, bob):
    blob = encrypt_bytes(b"imzali", [bob.card], signer=alice)
    header, chunks = _chunks(blob, _header_len(blob))
    unsigned_header = bytearray(header)
    unsigned_header[6] = 0  # imza bayrağını sil
    with pytest.raises(DecryptionError):
        decrypt_bytes(bytes(unsigned_header) + b"".join(chunks[:-1]), bob)


def test_require_signature(bob):
    blob = encrypt_bytes(b"imzasiz", [bob.card])
    _, result = decrypt_bytes(blob, bob)
    assert not result.signed
    with pytest.raises(DecryptionError):
        decrypt_bytes(blob, bob, require_signature=True)


def test_signer_resolved_from_contacts(tmp_path, alice, bob):
    book = ContactBook(tmp_path)
    book.add(alice.card, verified=True)
    _, result = decrypt_bytes(encrypt_bytes(b"x", [bob.card], signer=alice), bob, book)
    assert result.signer.name == "Alice" and result.signer_verified
    book.set_verified("Alice", False)
    _, result = decrypt_bytes(encrypt_bytes(b"x", [bob.card], signer=alice), bob, book)
    assert result.signer.name == "Alice" and not result.signer_verified


def test_unknown_signer_is_reported(bob, eve):
    _, result = decrypt_bytes(encrypt_bytes(b"x", [bob.card], signer=eve), bob, None)
    assert result.signed and result.signer is None
    assert "kontaktlarında yoxdur" in result.signer_label()


def test_wrong_alg_flag_and_garbage(bob):
    with pytest.raises(FormatError):
        decrypt_bytes(b"not a pyencrypt file", bob)
    blob = bytearray(encrypt_bytes(b"x", [bob.card], alg=ALG_X25519))
    blob[5] = ALG_RSA
    with pytest.raises(DecryptionError):
        decrypt_bytes(bytes(blob), bob)


def test_armor_roundtrip(alice, bob):
    armored = encrypt_text("Salam 👋", [bob.card], signer=alice)
    assert armored.startswith("-----BEGIN PYENCRYPT MESSAGE-----")
    text, _ = decrypt_text("  \n" + armored.replace("\n", "\r\n") + "\n", bob)
    assert text == "Salam 👋"
    assert dearmor(armor(b"abc")) == b"abc"
    with pytest.raises(FormatError):
        dearmor("bu base64 deyil!!!")


def test_file_roundtrip_and_no_partial_output(tmp_path, alice, bob):
    src = tmp_path / "sened.bin"
    src.write_bytes(bytes(range(256)) * 2000)
    enc = tmp_path / "sened.bin.pye"
    encrypt_file(src, enc, [bob.card], signer=alice)
    out = tmp_path / "out.bin"
    decrypt_file(enc, out, bob)
    assert out.read_bytes() == src.read_bytes()

    corrupted = bytearray(enc.read_bytes())
    corrupted[-10] ^= 0xFF
    enc.write_bytes(bytes(corrupted))
    bad = tmp_path / "bad.bin"
    with pytest.raises(DecryptionError):
        decrypt_file(enc, bad, bob)
    assert not bad.exists()
    assert not list(tmp_path.glob(".pyencrypt-*"))
