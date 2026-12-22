"""
DeadLine əmr sətri aləti.

    python -m pyencrypt init --name Mikayil
    python -m pyencrypt card -o mikayil.card.json
    python -m pyencrypt contacts add kamran.card.json
    python -m pyencrypt encrypt -r Kamran -i sened.pdf -o sened.pdf.pye
    python -m pyencrypt decrypt -i sened.pdf.pye -o sened.pdf
    python -m pyencrypt encrypt -r Kamran -t "Salam"      (mətn → ekrana)
    python -m pyencrypt decrypt                            (şifrəli mətni yapışdır)
    python -m pyencrypt relay --port 8765                  (chat üçün rele server)
    python -m pyencrypt gui                                (qrafik interfeys)
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

from . import __version__
from .container import (ALG_RSA, ALG_X25519, decrypt_file, decrypt_text, encrypt_file, encrypt_text,
                        peek_info)
from .errors import PyEncryptError
from .keys import DEFAULT_HOME, MIN_PASSPHRASE, Contact, ContactBook, Identity

PASS_ENV = "PYENCRYPT_PASSPHRASE"  # yalnız avtomatlaşdırma və testlər üçün


def _ask_passphrase(confirm: bool = False) -> str:
    env = os.environ.get(PASS_ENV)
    if env is not None:
        return env
    first = getpass.getpass("Parol: ")
    if confirm:
        if len(first) < MIN_PASSPHRASE:
            raise PyEncryptError(f"Parol ən azı {MIN_PASSPHRASE} simvol olmalıdır.")
        if getpass.getpass("Parolu təkrarla: ") != first:
            raise PyEncryptError("Parollar eyni deyil.")
    return first


def _load_identity(home: Path) -> Identity:
    return Identity.load(home, _ask_passphrase())


def _resolve_recipients(book: ContactBook, names: list[str]) -> list[Contact]:
    recipients = []
    for name in names:
        contact = book.get(name)
        if not book.is_verified(contact):
            print(f"Diqqət: {contact.name} kontaktının barmaq izi təsdiqlənməyib "
                  f"('contacts verify {contact.name}').", file=sys.stderr)
        recipients.append(contact)
    return recipients


def cmd_init(args):
    if Identity.exists(args.home) and not args.force:
        raise PyEncryptError(f"Açarlar artıq var: {args.home}. Köhnə açarlar silinsə, onlarla şifrələnmiş "
                             f"mesajlar həmişəlik açılmaz olur. Əminsənsə: init --force")
    if args.force and Identity.exists(args.home) and os.environ.get(PASS_ENV) is None:
        if input("Köhnə açarlar SİLİNƏCƏK. Davam etmək üçün 'sil' yaz: ").strip().lower() != "sil":
            print("Ləğv edildi.")
            return
    passphrase = _ask_passphrase(confirm=True)
    print("Açarlar yaradılır (RSA-3072, Ed25519, X25519)…")
    identity = Identity.generate(args.name)
    path = identity.save(args.home, passphrase, overwrite=args.force)
    print(f"Hazırdır: {path}")
    print(f"Sənin barmaq izin: {identity.card.fingerprint()}")


def cmd_card(args):
    identity = _load_identity(args.home)
    text = identity.card.to_json()
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"Açıq kart yazıldı: {args.output} (paylaşmaq təhlükəsizdir)")
    else:
        print(text)
    print(f"Barmaq izi: {identity.card.fingerprint()}", file=sys.stderr)


def cmd_fingerprint(args):
    print(_load_identity(args.home).card.fingerprint())


def cmd_contacts(args):
    book = ContactBook(args.home)
    if args.action == "add":
        contact = Contact.from_json(Path(args.file).read_text(encoding="utf-8"))
        print(f"Ad: {contact.name}\nBarmaq izi: {contact.fingerprint()}")
        print("Bu kodu sahibi ilə telefonda və ya üzbəüz müqayisə et.")
        verified = args.verified or (os.environ.get(PASS_ENV) is None and
                                     input("Kod eynidir? (b/x) [x]: ").strip().lower() in ("b", "bəli", "y", "yes"))
        book.add(contact, verified=verified)
        print("Əlavə olundu." + ("" if book.is_verified(contact) else " (təsdiqlənməyib)"))
    elif args.action == "list":
        contacts = book.all()
        if not contacts:
            print("Kontakt yoxdur.")
        for c in contacts:
            mark = "✓" if book.is_verified(c) else "!"
            print(f"{mark} {c.name:20} {c.fingerprint()}")
    elif args.action == "verify":
        contact = book.get(args.name)
        print(f"{contact.name}: {contact.fingerprint()}")
        if args.yes or input("Kod sahibinin dediyi ilə eynidir? (b/x) [x]: ").strip().lower() in ("b", "bəli", "y"):
            book.set_verified(contact.name, True)
            print("Təsdiqləndi.")
    elif args.action == "remove":
        book.remove(args.name)
        print("Silindi.")


def cmd_encrypt(args):
    book = ContactBook(args.home)
    recipients = _resolve_recipients(book, args.recipient)
    need_identity = not args.no_sign or not args.no_self
    identity = _load_identity(args.home) if need_identity else None
    if identity and not args.no_self:
        recipients.append(identity.card)  # özün də aça biləsən ("encrypt to self")
    options = dict(alg=ALG_RSA if args.rsa else ALG_X25519, signer=None if args.no_sign else identity)

    if args.input:
        output = Path(args.output or f"{args.input}.pye")
        if output.exists() and not args.force:
            raise PyEncryptError(f"{output} artıq var. Üzərinə yazmaq üçün --force.")
        encrypt_file(Path(args.input), output, recipients, **options)
        print(f"Şifrələndi: {output}")
        return
    text = args.text if args.text is not None else sys.stdin.read()
    armored = encrypt_text(text, recipients, **options)
    if args.output:
        Path(args.output).write_text(armored + "\n", encoding="utf-8")
        print(f"Şifrələndi: {args.output}")
    else:
        print(armored)


def cmd_decrypt(args):
    identity = _load_identity(args.home)
    book = ContactBook(args.home)
    if args.input and not args.input.endswith((".asc", ".txt")):
        with open(args.input, "rb") as fh:
            is_binary = fh.read(4) == b"PYE1"
    else:
        is_binary = False
    if is_binary:
        output = Path(args.output or (args.input[:-4] if args.input.endswith(".pye") else args.input + ".dec"))
        if output.exists() and not args.force:
            raise PyEncryptError(f"{output} artıq var. Üzərinə yazmaq üçün --force.")
        result = decrypt_file(Path(args.input), output, identity, book, require_signature=args.require_signature)
        print(f"Açıldı: {output}")
    else:
        armored = Path(args.input).read_text(encoding="utf-8") if args.input else sys.stdin.read()
        text, result = decrypt_text(armored, identity, book, require_signature=args.require_signature)
        if args.output:
            Path(args.output).write_text(text, encoding="utf-8")
            print(f"Açıldı: {args.output}")
        else:
            print(text)
    print(f"[{result.algorithm}] {result.signer_label()}", file=sys.stderr)


def cmd_info(args):
    with open(args.input, "rb") as fh:
        alg, signed, ids = peek_info(fh)
    print(f"Alqoritm: {alg}\nİmzalı: {'bəli' if signed else 'xeyr'}\nAlıcı sayı: {len(ids)}")


def cmd_relay(args):
    from .chat.relay import run_relay
    run_relay(args.host, args.port, args.cert, args.key, args.public_host)


def cmd_gui(args):
    from .gui import main as gui_main
    gui_main(args.home)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pyencrypt", description="Hibrid şifrələmə, imza və şifrəli chat.")
    p.add_argument("--version", action="version", version=f"DeadLine {__version__}")
    p.add_argument("--home", type=Path, default=DEFAULT_HOME, help="açar qovluğu (standart: ~/.pyencrypt)")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("init", help="yeni açarlar yarat")
    s.add_argument("--name", required=True)
    s.add_argument("--force", action="store_true", help="mövcud açarların üzərinə yaz (TƏHLÜKƏLİ)")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("card", help="açıq kartını ixrac et")
    s.add_argument("-o", "--output")
    s.set_defaults(func=cmd_card)

    sub.add_parser("fingerprint", help="barmaq izini göstər").set_defaults(func=cmd_fingerprint)

    s = sub.add_parser("contacts", help="kontaktlar")
    csub = s.add_subparsers(dest="action", required=True)
    c = csub.add_parser("add")
    c.add_argument("file")
    c.add_argument("--verified", action="store_true", help="barmaq izi artıq yoxlanılıb")
    csub.add_parser("list")
    c = csub.add_parser("verify")
    c.add_argument("name")
    c.add_argument("--yes", action="store_true")
    c = csub.add_parser("remove")
    c.add_argument("name")
    s.set_defaults(func=cmd_contacts)

    s = sub.add_parser("encrypt", help="fayl və ya mətn şifrələ")
    s.add_argument("-r", "--recipient", action="append", required=True, help="kontakt adı (bir neçə dəfə olar)")
    s.add_argument("-i", "--input")
    s.add_argument("-o", "--output")
    s.add_argument("-t", "--text")
    s.add_argument("--rsa", action="store_true", help="X25519 əvəzinə RSA-3072")
    s.add_argument("--no-sign", action="store_true", help="imzalama")
    s.add_argument("--no-self", action="store_true", help="özün üçün nüsxə saxlama")
    s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_encrypt)

    s = sub.add_parser("decrypt", help="fayl və ya mətn aç")
    s.add_argument("-i", "--input")
    s.add_argument("-o", "--output")
    s.add_argument("--require-signature", action="store_true")
    s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_decrypt)

    s = sub.add_parser("info", help="şifrəli faylın başlığını göstər (açmadan)")
    s.add_argument("input")
    s.set_defaults(func=cmd_info)

    s = sub.add_parser("relay", help="chat üçün rele server")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8765)
    s.add_argument("--cert", help="TLS sertifikatı (wss:// üçün)")
    s.add_argument("--key", help="TLS gizli açarı")
    s.add_argument("--public-host", help="klientlərin yazdığı ünvan, məs. chat.example.com:8765")
    s.set_defaults(func=cmd_relay)

    sub.add_parser("gui", help="qrafik interfeys").set_defaults(func=cmd_gui)
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    try:
        args.func(args)
    except PyEncryptError as exc:
        print(f"Xəta: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nDayandırıldı.", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
