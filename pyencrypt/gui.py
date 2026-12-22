"""
DeadLine qrafik interfeysi.

Söhbət bölməsi iki paneldən ibarətdir:
    - Əsas panel "Şəbəkədə görünən": serverə və şəbəkəyə gedən/gələn xam məlumat (şifrəli)
    - Yan panel "Sənin gördüyün": avtomatik deşifrə olunmuş mesajlar və yazma sahəsi
Əlavə bölmələr: Fayllar (şifrələ/aç) və Kontaktlar (kart, barmaq izi, təsdiq).
"""

from __future__ import annotations

import json
import os
import queue
import time
import tkinter.font as tkfont
from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk

from . import history as chat_history
from .container import ALG_RSA, ALG_X25519, decrypt_file, encrypt_file
from .errors import PyEncryptError
from .keys import DEFAULT_HOME, MIN_PASSPHRASE, Contact, ContactBook, Identity

BG = "#0E1015"
PANEL = "#151821"
RAISED = "#1C2030"
HOVER = "#232838"
BORDER = "#262B38"
TEXT = "#E8EAF0"
MUTED = "#8C93A6"
FAINT = "#5C6376"
ACCENT = "#3DDC97"
ACCENT_HOVER = "#5FE6AB"
ON_ACCENT = "#0B1A13"
WARN = "#F5B94C"
DANGER = "#FF6B6B"
MINE = "#173A2C"
THEIRS = "#1C2030"
MAX_CARD_BYTES = 64 * 1024
PASTE_HINT = "Kontaktın kartını bura yapışdır (brauzer versiyasında 'Kartı kopyala' ilə kopyalanan JSON mətni)"
DEFAULT_RELAY = os.environ.get("PYENCRYPT_RELAY", "wss://deadline.deadline-chat.workers.dev/ws")


def _family(root, options, fallback):
    families = set(tkfont.families(root))
    return next((f for f in options if f in families), fallback)


class App(ctk.CTk):
    def __init__(self, home: Path = DEFAULT_HOME):
        ctk.set_appearance_mode("dark")
        super().__init__(fg_color=BG)
        self.title("DeadLine")
        self.geometry("1280x780")
        self.minsize(1080, 680)
        self.home = Path(home)
        self.book = ContactBook(self.home)
        self.identity: Identity | None = None
        self.client = None
        self._gen = 0  # hər qoşulmanın nömrəsi: köhnə klientin gecikmiş hadisələri nəzərə alınmır
        self.events: queue.Queue = queue.Queue()
        self.selected: str | None = None
        self.history: dict[str, list[tuple[bool, str, int]]] = {}
        self.wire: dict[str, list[str]] = {}
        self.online: set[str] = set()
        self.session_codes: dict[str, str] = {}
        self.side_visible = True
        self.unsaved = 0

        text = _family(self, ("Segoe UI Variable Display", "Segoe UI", "Helvetica"), "TkDefaultFont")
        mono = _family(self, ("Cascadia Mono", "Consolas", "Courier New"), "TkFixedFont")
        self.f = {
            "brand": ctk.CTkFont(family=text, size=22, weight="bold"),
            "h": ctk.CTkFont(family=text, size=15, weight="bold"),
            "body": ctk.CTkFont(family=text, size=13),
            "small": ctk.CTkFont(family=text, size=12),
            "mono": ctk.CTkFont(family=mono, size=12),
            "mono_small": ctk.CTkFont(family=mono, size=11),
        }
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        icon = Path(__file__).parent / "assets" / "icon.ico"
        if icon.exists():  # customtkinter öz ikonunu ~200 ms sonra qoyur, ona görə bir az gözləyirik
            self.after(300, lambda: self.iconbitmap(str(icon)))
        self._show_gate()
        self.after(100, self._poll_events)

    # =====================================================================
    # Giriş ekranı: açar yarat və ya parolla aç
    # =====================================================================

    def _clear(self):
        for child in self.winfo_children():
            child.destroy()

    def _show_gate(self):
        self._clear()
        card = ctk.CTkFrame(self, fg_color=PANEL, corner_radius=16, border_width=1, border_color=BORDER)
        card.place(relx=0.5, rely=0.5, anchor="center")
        inner = ctk.CTkFrame(card, fg_color="transparent")
        inner.pack(padx=36, pady=32)
        ctk.CTkLabel(inner, text="DeadLine", font=self.f["brand"], text_color=TEXT).pack(anchor="w")
        self.gate_error = ctk.CTkLabel(inner, text="", font=self.f["small"], text_color=DANGER, anchor="w",
                                       wraplength=340, justify="left")
        exists = Identity.exists(self.home)
        if exists:
            ctk.CTkLabel(inner, text="Açarlarını açmaq üçün parolu daxil et", font=self.f["body"],
                         text_color=MUTED).pack(anchor="w", pady=(2, 18))
            self.pass1 = self._entry(inner, "Parol", show="•")
            self.pass1.bind("<Return>", lambda _e: self.unlock())
            self.gate_error.pack(fill="x", pady=(6, 0))
            self._primary(inner, "Aç", self.unlock).pack(fill="x", pady=(12, 0))
        else:
            ctk.CTkLabel(inner, text="Yeni açarlar yarat (RSA-3072, Ed25519, X25519)", font=self.f["body"],
                         text_color=MUTED).pack(anchor="w", pady=(2, 18))
            self.name_entry = self._entry(inner, "Adın (kontaktların səni belə görəcək)")
            self.pass1 = self._entry(inner, f"Parol (ən azı {MIN_PASSPHRASE} simvol)", show="•")
            self.pass2 = self._entry(inner, "Parolu təkrarla", show="•")
            self.pass2.bind("<Return>", lambda _e: self.create_identity())
            ctk.CTkLabel(inner, text="Parol unudulsa, açarları bərpa etmək mümkün deyil.",
                         font=self.f["small"], text_color=WARN, anchor="w").pack(fill="x", pady=(4, 0))
            self.gate_error.pack(fill="x", pady=(6, 0))
            self._primary(inner, "Açarları yarat", self.create_identity).pack(fill="x", pady=(12, 0))
        self.pass1.focus_set()

    def _entry(self, master, placeholder, show=None, width=340):
        entry = ctk.CTkEntry(master, placeholder_text=placeholder, width=width, height=40, corner_radius=10,
                             border_width=1, border_color=BORDER, fg_color=RAISED, text_color=TEXT,
                             placeholder_text_color=FAINT, font=self.f["body"], show=show)
        entry.pack(fill="x", pady=4)
        return entry

    def _primary(self, master, text, command, **kw):
        kw.setdefault("height", 40)
        return ctk.CTkButton(master, text=text, command=command, corner_radius=10, fg_color=ACCENT,
                             hover_color=ACCENT_HOVER, text_color=ON_ACCENT, font=self.f["h"], **kw)

    def _secondary(self, master, text, command, **kw):
        kw.setdefault("height", 34)
        return ctk.CTkButton(master, text=text, command=command, corner_radius=8, fg_color=RAISED,
                             hover_color=HOVER, text_color=TEXT, border_width=1, border_color=BORDER,
                             font=self.f["body"], **kw)

    def create_identity(self):
        name = self.name_entry.get().strip()
        p1, p2 = self.pass1.get(), self.pass2.get()
        if not name:
            self.gate_error.configure(text="Ad daxil et.")
            return
        if len(p1) < MIN_PASSPHRASE:
            self.gate_error.configure(text=f"Parol ən azı {MIN_PASSPHRASE} simvol olmalıdır.")
            return
        if p1 != p2:
            self.gate_error.configure(text="Parollar eyni deyil.")
            return
        self.gate_error.configure(text="Açarlar yaradılır…", text_color=MUTED)
        self.update_idletasks()
        try:
            identity = Identity.generate(name)
            identity.save(self.home, p1)
        except PyEncryptError as exc:
            self.gate_error.configure(text=str(exc), text_color=DANGER)
            return
        self.identity = identity
        self._show_main()

    def unlock(self, passphrase: str | None = None):
        try:
            self.identity = Identity.load(self.home, passphrase if passphrase is not None else self.pass1.get())
        except PyEncryptError as exc:
            self.gate_error.configure(text=str(exc))
            self.pass1.delete(0, "end")
            return
        self._show_main()

    # =====================================================================
    # Əsas pəncərə
    # =====================================================================

    def _show_main(self):
        self._clear()
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        self._build_header()
        tabs = ctk.CTkTabview(self, fg_color=BG, segmented_button_fg_color=PANEL,
                              segmented_button_selected_color=RAISED, segmented_button_selected_hover_color=HOVER,
                              segmented_button_unselected_color=PANEL, segmented_button_unselected_hover_color=HOVER,
                              text_color=TEXT, anchor="w")
        tabs.grid(row=1, column=0, sticky="nsew", padx=14, pady=(0, 14))
        self.tabs = tabs
        self._build_chat(tabs.add("Söhbət"))
        self._build_files(tabs.add("Fayllar"))
        self._build_contacts(tabs.add("Kontaktlar"))
        self._refresh_all_contacts()

    def _build_header(self):
        head = ctk.CTkFrame(self, fg_color="transparent")
        head.grid(row=0, column=0, sticky="ew", padx=20, pady=(16, 6))
        head.grid_columnconfigure(1, weight=1)
        left = ctk.CTkFrame(head, fg_color="transparent")
        left.grid(row=0, column=0, sticky="w")
        ctk.CTkLabel(left, text="DeadLine", font=self.f["brand"], text_color=TEXT).pack(anchor="w")
        card = self.identity.card
        ctk.CTkLabel(left, text=f"{card.name} · barmaq izi {card.fingerprint()}", font=self.f["mono_small"],
                     text_color=MUTED).pack(anchor="w")

        right = ctk.CTkFrame(head, fg_color="transparent")
        right.grid(row=0, column=2, sticky="e")
        self.status = ctk.CTkLabel(right, text="● Oflayn", font=self.f["small"], text_color=FAINT)
        self.status.pack(side="left", padx=(0, 12))
        self.relay_entry = ctk.CTkEntry(right, width=230, height=34, corner_radius=8, border_width=1,
                                        border_color=BORDER, fg_color=RAISED, text_color=TEXT, font=self.f["mono_small"])
        self.relay_entry.insert(0, DEFAULT_RELAY)
        self.relay_entry.pack(side="left", padx=(0, 8))
        self.connect_btn = self._primary(right, "Qoşul", self.toggle_connection, width=110, height=34)
        self.connect_btn.pack(side="left")

    # ---------------- Söhbət ----------------

    def _build_chat(self, tab):
        tab.grid_columnconfigure(1, weight=3)
        tab.grid_columnconfigure(2, weight=2)
        tab.grid_rowconfigure(0, weight=1)
        self.chat_tab = tab

        contacts = ctk.CTkFrame(tab, fg_color=PANEL, corner_radius=12, width=220)
        contacts.grid(row=0, column=0, sticky="nsw", padx=(0, 10))
        contacts.grid_propagate(False)
        ctk.CTkLabel(contacts, text="Kontaktlar", font=self.f["h"], text_color=TEXT, anchor="w").pack(
            fill="x", padx=14, pady=(12, 6))
        self.contact_list = ctk.CTkScrollableFrame(contacts, fg_color="transparent")
        self.contact_list.pack(fill="both", expand=True, padx=4, pady=(0, 8))

        net = ctk.CTkFrame(tab, fg_color=PANEL, corner_radius=12)
        net.grid(row=0, column=1, sticky="nsew")
        top = ctk.CTkFrame(net, fg_color="transparent")
        top.pack(fill="x", padx=14, pady=(12, 0))
        ctk.CTkLabel(top, text="Şəbəkədə görünən", font=self.f["h"], text_color=TEXT).pack(side="left")
        self.side_btn = self._secondary(top, "Yan paneli gizlət", self.toggle_side, width=150, height=30)
        self.side_btn.pack(side="right")
        self._secondary(top, "Keçmişi aç…", self.open_history, width=120, height=30).pack(side="right", padx=(0, 6))
        self._secondary(top, "Keçmişi saxla…", self.save_history_dialog, width=130, height=30).pack(
            side="right", padx=(0, 6))
        ctk.CTkLabel(net, text="Serverin və trafiki dinləyən hər kəsin gördüyü budur. Açıq mətn şəbəkəyə çıxmır.",
                     font=self.f["small"], text_color=MUTED, anchor="w").pack(fill="x", padx=14, pady=(2, 8))
        self.wire_box = ctk.CTkTextbox(net, fg_color=BG, text_color=MUTED, font=self.f["mono_small"],
                                       corner_radius=8, wrap="char", border_width=1, border_color=BORDER)
        self.wire_box.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self.wire_box.tag_config("out", foreground=ACCENT)
        self.wire_box.tag_config("in", foreground=WARN)
        self.wire_box.configure(state="disabled")

        side = ctk.CTkFrame(tab, fg_color=PANEL, corner_radius=12)
        side.grid(row=0, column=2, sticky="nsew", padx=(10, 0))
        self.side = side
        self.chat_title = ctk.CTkLabel(side, text="Sənin gördüyün", font=self.f["h"], text_color=TEXT, anchor="w")
        self.chat_title.pack(fill="x", padx=14, pady=(12, 0))
        self.banner = ctk.CTkLabel(side, text="Soldan kontakt seç.", font=self.f["small"], text_color=MUTED,
                                   anchor="w", justify="left", wraplength=360)
        self.banner.pack(fill="x", padx=14, pady=(2, 8))
        self.bubbles = ctk.CTkScrollableFrame(side, fg_color=BG, corner_radius=8)
        self.bubbles.pack(fill="both", expand=True, padx=12)
        composer = ctk.CTkFrame(side, fg_color="transparent")
        composer.pack(fill="x", padx=12, pady=12)
        self.msg_entry = ctk.CTkEntry(composer, placeholder_text="Mesaj yaz…", height=40, corner_radius=10,
                                      border_width=1, border_color=BORDER, fg_color=RAISED, text_color=TEXT,
                                      placeholder_text_color=FAINT, font=self.f["body"])
        self.msg_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self.msg_entry.bind("<Return>", lambda _e: self.send_message())
        self._primary(composer, "Göndər", self.send_message, width=90).pack(side="right")

    def toggle_side(self):
        self.side_visible = not self.side_visible
        if self.side_visible:
            self.side.grid()
            self.side_btn.configure(text="Yan paneli gizlət")
        else:
            self.side.grid_remove()
            self.side_btn.configure(text="Yan paneli göstər")

    def _refresh_contacts(self):
        for child in self.contact_list.winfo_children():
            child.destroy()
        contacts = self.book.all()
        if not contacts:
            ctk.CTkLabel(self.contact_list, text="Kontakt yoxdur.\n'Kontaktlar' bölməsindən\nkart əlavə et.",
                         font=self.f["small"], text_color=MUTED, justify="left").pack(anchor="w", padx=10, pady=8)
        for c in contacts:
            dot = "●" if c.name in self.online else "○"
            mark = "  ✓" if self.book.is_verified(c) else "  !"
            btn = ctk.CTkButton(self.contact_list, text=f"{dot}  {c.name}{mark}", anchor="w", height=36,
                                corner_radius=8, font=self.f["body"],
                                fg_color=RAISED if c.name == self.selected else "transparent",
                                hover_color=HOVER, text_color=ACCENT if c.name in self.online else TEXT,
                                command=lambda n=c.name: self.select_contact(n))
            btn.pack(fill="x", pady=1)

    def _refresh_all_contacts(self):
        """Kontakt əlavə/silmə/təsdiq zamanı: bütün siyahılar yenilənir."""
        self._refresh_contacts()
        self._refresh_file_recipients()
        self._refresh_contact_cards()

    def select_contact(self, name: str):
        self.selected = name
        self._refresh_contacts()
        self._render_chat()

    def _render_chat(self):
        for child in self.bubbles.winfo_children():
            child.destroy()
        name = self.selected
        self.wire_box.configure(state="normal")
        self.wire_box.delete("1.0", "end")
        if name is None:
            self.wire_box.configure(state="disabled")
            return
        contact = self.book.get(name)
        verified = self.book.is_verified(contact)
        self.chat_title.configure(text=f"Sənin gördüyün · {name}")
        lines = []
        if not verified:
            lines.append("⚠ Barmaq izi təsdiqlənməyib. 'Kontaktlar' bölməsində yoxla.")
        if name in self.session_codes:
            lines.append(f"🔒 Şifrəli sessiya · söhbət kodu {self.session_codes[name]}")
        elif name in self.online:
            lines.append("Şifrəli sessiya qurulur…")
        else:
            lines.append(f"{name} oflayndır.")
        self.banner.configure(text="\n".join(lines), text_color=WARN if not verified else MUTED)
        for mine, text, ts in self.history.get(name, []):
            self._bubble(mine, text, ts)
        for line in self.wire.get(name, []):
            self._append_wire(line)
        self.wire_box.configure(state="disabled")
        self.after(50, lambda: self.bubbles._parent_canvas.yview_moveto(1.0))

    def _bubble(self, mine: bool, text: str, ts: int):
        row = ctk.CTkFrame(self.bubbles, fg_color="transparent")
        row.pack(fill="x", pady=3)
        bubble = ctk.CTkFrame(row, fg_color=MINE if mine else THEIRS, corner_radius=12)
        bubble.pack(side="right" if mine else "left", padx=4)
        ctk.CTkLabel(bubble, text=text, font=self.f["body"], text_color=TEXT, wraplength=300, justify="left",
                     anchor="w").pack(padx=12, pady=(8, 0), anchor="w")
        fmt = "%H:%M" if time.localtime(ts)[:3] == time.localtime()[:3] else "%d.%m.%Y %H:%M"
        stamp = time.strftime(fmt, time.localtime(ts)) + ("" if mine else "  · deşifrə olundu ✓")
        ctk.CTkLabel(bubble, text=stamp, font=self.f["small"], text_color=FAINT, height=16).pack(
            padx=12, pady=(0, 6), anchor="e" if mine else "w")

    def _append_wire(self, line: str):
        tag = "out" if " → " in line[:12] else "in"
        self.wire_box.insert("end", line + "\n\n", tag)
        self.wire_box.see("end")

    @staticmethod
    def _format_wire(direction: str, data: dict) -> str:
        arrow = "→" if direction == "out" else "←"
        kind = data.get("type")
        label = {"hs1": "açar mübadiləsi (hs1)", "hs2": "açar mübadiləsi (hs2)"}.get(kind, f"mesaj #{data.get('n')}")
        body = json.dumps(data, ensure_ascii=False)
        if len(body) > 420:
            body = body[:420] + "…"
        return f"{time.strftime('%H:%M:%S')} {arrow} {label}\n{body}"

    def send_message(self):
        text = self.msg_entry.get().strip()
        if not text or self.selected is None:
            return
        if self.client is None:
            self.banner.configure(text="Əvvəlcə serverə qoşul.", text_color=WARN)
            return
        self.msg_entry.delete(0, "end")
        self.client.send_text(self.book.get(self.selected), text)

    # ---------------- Qoşulma və hadisələr ----------------

    def toggle_connection(self):
        if self.client is not None:
            self.disconnect()
            return
        from .chat.client import ThreadedChatClient, check_relay_url
        try:
            url = check_relay_url(self.relay_entry.get())
        except PyEncryptError as exc:
            self.status.configure(text="● " + str(exc)[:70], text_color=DANGER)
            return
        self.status.configure(text="● Qoşulur…", text_color=WARN)
        self._gen += 1
        gen = self._gen
        self.client = ThreadedChatClient(self.identity, self.book, url,
                                         lambda e: self.events.put({**e, "_gen": gen}), reconnect=True)
        self.client.start()
        self.connect_btn.configure(text="Ayrıl")

    def disconnect(self):
        client, self.client = self.client, None
        self._gen += 1  # bu klientdən gələn qalan hadisələr atılır
        if client is not None:
            client.stop()
        self._show_offline()

    def _show_offline(self):
        self.status.configure(text="● Oflayn", text_color=FAINT)
        self.connect_btn.configure(text="Qoşul")
        self.online.clear()
        self.session_codes.clear()
        self._refresh_contacts()
        self._render_chat()

    def _poll_events(self):
        try:
            while True:
                self._on_event(self.events.get_nowait())
        except queue.Empty:
            pass
        self.after(100, self._poll_events)

    def _on_event(self, e: dict):
        if e.get("_gen", self._gen) != self._gen:
            return  # artıq ayrılmış köhnə bağlantıdan
        kind = e["kind"]
        name = e.get("contact")
        if kind == "status":
            state = e.get("state", "online" if e["text"].startswith("Qoşuldu") else "offline")
            if state == "online":
                secure = self.relay_entry.get().startswith("wss://")
                self.status.configure(text="● " + ("Qoşulub (TLS)" if secure else "Qoşulub"), text_color=ACCENT)
            elif state == "reconnecting":
                self.status.configure(text="● " + e["text"], text_color=WARN)
                self.online.clear()
                self.session_codes.clear()
                self._refresh_contacts()
                self._render_chat()
            else:
                self.client = None
                self._show_offline()
        elif kind == "presence":
            (self.online.add if e["online"] else self.online.discard)(name)
            if not e["online"]:
                self.session_codes.pop(name, None)
            self._refresh_contacts()
            if name == self.selected:
                self._render_chat()
        elif kind == "session":
            self.session_codes[name] = e["code"]
            if name == self.selected:
                self._render_chat()
        elif kind == "wire":
            line = self._format_wire(e["direction"], e["data"])
            self.wire.setdefault(name, []).append(line)
            if name == self.selected:
                self.wire_box.configure(state="normal")
                self._append_wire(line)
                self.wire_box.configure(state="disabled")
        elif kind == "message":
            self.history.setdefault(name, []).append((e["mine"], e["text"], e["ts"]))
            self.unsaved += 1
            if name == self.selected:
                self._bubble(e["mine"], e["text"], e["ts"])
                self.after(50, lambda: self.bubbles._parent_canvas.yview_moveto(1.0))
            elif not e["mine"] and self.selected is None:
                self.select_contact(name)
        elif kind == "error":
            if name is None or name == self.selected:
                self.banner.configure(text=e["text"], text_color=DANGER)
            if name is None and self.client is None:
                self.status.configure(text="● " + e["text"][:60], text_color=DANGER)

    # ---------------- Fayllar ----------------

    def _build_files(self, tab):
        tab.grid_columnconfigure((0, 1), weight=1, uniform="files")
        tab.grid_rowconfigure(0, weight=1)
        enc = ctk.CTkFrame(tab, fg_color=PANEL, corner_radius=12)
        enc.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        ctk.CTkLabel(enc, text="Faylı şifrələ", font=self.f["h"], text_color=TEXT, anchor="w").pack(
            fill="x", padx=18, pady=(16, 4))
        self.enc_path = ctk.CTkLabel(enc, text="Fayl seçilməyib", font=self.f["small"], text_color=MUTED, anchor="w")
        self.enc_path.pack(fill="x", padx=18)
        self._secondary(enc, "Fayl seç…", self._pick_encrypt_file, width=140).pack(anchor="w", padx=18, pady=8)
        ctk.CTkLabel(enc, text="Alıcılar", font=self.f["body"], text_color=TEXT, anchor="w").pack(
            fill="x", padx=18, pady=(8, 0))
        self.file_recipients = ctk.CTkScrollableFrame(enc, fg_color=BG, height=150, corner_radius=8)
        self.file_recipients.pack(fill="x", padx=18, pady=6)
        self.opt_sign = ctk.BooleanVar(value=True)
        self.opt_self = ctk.BooleanVar(value=True)
        self.opt_rsa = ctk.BooleanVar(value=False)
        for var, label in ((self.opt_sign, "İmzala (alıcı göndərənin sən olduğunu bilsin)"),
                           (self.opt_self, "Özüm də aça bilim"),
                           (self.opt_rsa, "X25519 əvəzinə RSA-3072 istifadə et")):
            ctk.CTkCheckBox(enc, text=label, variable=var, font=self.f["small"], text_color=TEXT,
                            fg_color=ACCENT, hover_color=ACCENT_HOVER, checkmark_color=ON_ACCENT).pack(
                anchor="w", padx=18, pady=3)
        self._primary(enc, "Şifrələ", self.encrypt_selected_file, width=160).pack(anchor="w", padx=18, pady=12)
        self.enc_result = ctk.CTkLabel(enc, text="", font=self.f["small"], text_color=MUTED, anchor="w",
                                       justify="left", wraplength=480)
        self.enc_result.pack(fill="x", padx=18)

        dec = ctk.CTkFrame(tab, fg_color=PANEL, corner_radius=12)
        dec.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        ctk.CTkLabel(dec, text="Şifrəli faylı aç", font=self.f["h"], text_color=TEXT, anchor="w").pack(
            fill="x", padx=18, pady=(16, 4))
        ctk.CTkLabel(dec, text=".pye faylını seç. Fayl dəyişdirilibsə və ya imza yanlışdırsa, heç nə yazılmır.",
                     font=self.f["small"], text_color=MUTED, anchor="w", wraplength=480, justify="left").pack(
            fill="x", padx=18)
        self._primary(dec, "Fayl seç və aç…", self.decrypt_selected_file, width=180).pack(anchor="w", padx=18, pady=12)
        self.dec_result = ctk.CTkLabel(dec, text="", font=self.f["small"], text_color=MUTED, anchor="w",
                                       justify="left", wraplength=480)
        self.dec_result.pack(fill="x", padx=18)
        self.encrypt_source: Path | None = None
        self.recipient_vars: dict[str, ctk.BooleanVar] = {}

    def _refresh_file_recipients(self):
        for child in self.file_recipients.winfo_children():
            child.destroy()
        self.recipient_vars = {}
        for c in self.book.all():
            var = ctk.BooleanVar(value=False)
            self.recipient_vars[c.name] = var
            mark = "✓" if self.book.is_verified(c) else "! təsdiqlənməyib"
            ctk.CTkCheckBox(self.file_recipients, text=f"{c.name}  ({mark})", variable=var, font=self.f["small"],
                            text_color=TEXT, fg_color=ACCENT, hover_color=ACCENT_HOVER,
                            checkmark_color=ON_ACCENT).pack(anchor="w", pady=2)

    def _pick_encrypt_file(self):
        path = filedialog.askopenfilename(title="Şifrələnəcək fayl")
        if path:
            self.encrypt_source = Path(path)
            self.enc_path.configure(text=str(self.encrypt_source))

    def encrypt_selected_file(self):
        if self.encrypt_source is None:
            self.enc_result.configure(text="Əvvəlcə fayl seç.", text_color=DANGER)
            return
        recipients = [self.book.get(n) for n, v in self.recipient_vars.items() if v.get()]
        if self.opt_self.get():
            recipients.append(self.identity.card)
        if not recipients:
            self.enc_result.configure(text="Ən azı bir alıcı seç.", text_color=DANGER)
            return
        target = filedialog.asksaveasfilename(title="Şifrəli faylı saxla", defaultextension=".pye",
                                              initialfile=self.encrypt_source.name + ".pye")
        if not target:
            return
        try:
            encrypt_file(self.encrypt_source, Path(target), recipients,
                         alg=ALG_RSA if self.opt_rsa.get() else ALG_X25519,
                         signer=self.identity if self.opt_sign.get() else None)
        except (PyEncryptError, OSError) as exc:
            self.enc_result.configure(text=f"Xəta: {exc}", text_color=DANGER)
            return
        names = ", ".join(c.name for c in recipients)
        self.enc_result.configure(text=f"Şifrələndi: {target}\nAlıcılar: {names}", text_color=ACCENT)

    def decrypt_selected_file(self):
        src = filedialog.askopenfilename(title="Şifrəli fayl", filetypes=[("DeadLine", "*.pye"), ("Hamısı", "*.*")])
        if not src:
            return
        default = Path(src).name[:-4] if src.endswith(".pye") else Path(src).name + ".dec"
        target = filedialog.asksaveasfilename(title="Açılmış faylı saxla", initialfile=default)
        if not target:
            return
        try:
            result = decrypt_file(Path(src), Path(target), self.identity, self.book)
        except (PyEncryptError, OSError) as exc:
            self.dec_result.configure(text=f"Xəta: {exc}", text_color=DANGER)
            return
        color = ACCENT if result.signer_verified else WARN
        self.dec_result.configure(text=f"Açıldı: {target}\n[{result.algorithm}] {result.signer_label()}",
                                  text_color=color)

    # ---------------- Kontaktlar ----------------

    def _build_contacts(self, tab):
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=1)
        actions = ctk.CTkFrame(tab, fg_color=PANEL, corner_radius=12)
        actions.grid(row=0, column=0, sticky="ew")
        text = ("Kontakt əlavə etmək üçün onun açıq kart faylını (.json) idxal et və ya kartın mətnini aşağıya "
                "yapışdır. Sonra barmaq izini onunla telefonda və ya üzbəüz müqayisə et. Eynidirsə, 'Təsdiqlə' bas.")
        ctk.CTkLabel(actions, text=text, font=self.f["small"], text_color=MUTED, anchor="w", justify="left",
                     wraplength=900).pack(fill="x", padx=18, pady=(14, 8))
        row = ctk.CTkFrame(actions, fg_color="transparent")
        row.pack(fill="x", padx=18, pady=(0, 14))
        self._primary(row, "Kart idxal et…", self.import_card, width=160, height=36).pack(side="left")
        self._secondary(row, "Mənim kartımı ixrac et…", self.export_card, width=210).pack(side="left", padx=8)
        self._secondary(row, "Mənim kartımı kopyala", self.copy_card, width=190).pack(side="left")
        self.card_paste = ctk.CTkTextbox(actions, height=96, font=self.f["mono"], fg_color=RAISED, text_color=TEXT,
                                         border_width=1, border_color=BORDER, corner_radius=8, wrap="char")
        self.card_paste.pack(fill="x", padx=18, pady=(0, 8))
        self.card_paste.insert("1.0", PASTE_HINT)
        self.card_paste.configure(text_color=FAINT)
        self.card_paste.bind("<FocusIn>", self._paste_focus)
        paste_row = ctk.CTkFrame(actions, fg_color="transparent")
        paste_row.pack(fill="x", padx=18, pady=(0, 14))
        self._primary(paste_row, "Yapışdırılan kartı əlavə et", self.import_pasted_card, width=230, height=36).pack(
            side="left")
        self._secondary(paste_row, "Buferdən yapışdır", self._paste_clipboard, width=170).pack(side="left", padx=8)
        self.cards_frame = ctk.CTkScrollableFrame(tab, fg_color="transparent")
        self.cards_frame.grid(row=1, column=0, sticky="nsew", pady=(10, 0))

    def _refresh_contact_cards(self):
        for child in self.cards_frame.winfo_children():
            child.destroy()
        for c in self.book.all():
            verified = self.book.is_verified(c)
            box = ctk.CTkFrame(self.cards_frame, fg_color=PANEL, corner_radius=10)
            box.pack(fill="x", pady=4)
            box.grid_columnconfigure(0, weight=1)
            ctk.CTkLabel(box, text=c.name, font=self.f["h"], text_color=TEXT, anchor="w").grid(
                row=0, column=0, sticky="w", padx=16, pady=(10, 0))
            ctk.CTkLabel(box, text=c.fingerprint(), font=self.f["mono"], text_color=MUTED, anchor="w").grid(
                row=1, column=0, sticky="w", padx=16, pady=(0, 10))
            status = "✓ Təsdiqlənib" if verified else "! Təsdiqlənməyib"
            ctk.CTkLabel(box, text=status, font=self.f["small"], text_color=ACCENT if verified else WARN).grid(
                row=0, column=1, rowspan=2, padx=10)
            if not verified:
                self._primary(box, "Təsdiqlə", lambda n=c.name: self.verify_contact(n), width=110, height=32).grid(
                    row=0, column=2, rowspan=2, padx=6)
            self._secondary(box, "Sil", lambda n=c.name: self.remove_contact(n), width=70, height=32).grid(
                row=0, column=3, rowspan=2, padx=(0, 14))

    def _paste_focus(self, _event=None):
        if self.card_paste.get("1.0", "end").strip() == PASTE_HINT:
            self.card_paste.delete("1.0", "end")
            self.card_paste.configure(text_color=TEXT)

    def _paste_clipboard(self):
        try:
            text = self.clipboard_get()
        except Exception:  # bufer boşdur və ya mətn deyil
            text = ""
        if not text.strip():
            messagebox.showinfo("Bufer boşdur", "Əvvəlcə kontaktın kartını kopyala (məs. brauzer versiyasında 'Kartı kopyala').")
            return
        self._paste_focus()
        self.card_paste.delete("1.0", "end")
        self.card_paste.insert("1.0", text.strip())

    def import_pasted_card(self):
        text = self.card_paste.get("1.0", "end").strip()
        if not text or text == PASTE_HINT:
            messagebox.showinfo("Kart yoxdur", "Kontaktın kartını (JSON mətnini) xanaya yapışdır.")
            return
        if self.import_card(text=text):
            self.card_paste.delete("1.0", "end")

    def copy_card(self):
        self.clipboard_clear()
        self.clipboard_append(self.identity.card.to_json())
        messagebox.showinfo("Kart kopyalandı", "Kartın mətni buferdədir. Onu mesajla göndərə bilərsən: kart açıq "
                                               f"məlumatdır.\n\nBarmaq izin: {self.identity.card.fingerprint()}")

    def import_card(self, path: str | None = None, verified: bool | None = None, text: str | None = None) -> bool:
        if text is None:
            path = path or filedialog.askopenfilename(title="Kontaktın açıq kartı", filetypes=[("Kart", "*.json")])
            if not path:
                return False
        try:
            if text is None:
                if Path(path).stat().st_size > MAX_CARD_BYTES:
                    raise PyEncryptError("Bu fayl kart üçün çox böyükdür.")
                text = Path(path).read_text(encoding="utf-8")
            elif len(text.encode("utf-8")) > MAX_CARD_BYTES:
                raise PyEncryptError("Kart mətni çox böyükdür.")
            try:
                contact = Contact.from_json(text)
            except (ValueError, KeyError, TypeError) as exc:
                raise PyEncryptError("Kart oxuna bilmədi: mətn düzgün kart (JSON) deyil.") from exc
            if contact.fingerprint_bytes() == self.identity.card.fingerprint_bytes():
                raise PyEncryptError("Bu sənin öz kartındır.")
            if verified is None and self.book.is_verified(contact):
                verified = True
            if verified is None:
                verified = messagebox.askyesno(
                    "Barmaq izini yoxla",
                    f"{contact.name}\n\n{contact.fingerprint()}\n\nBu kodu {contact.name} ilə telefonda və ya "
                    f"üzbəüz müqayisə et. Eynidirmi?\n\n(Xeyr seçsən, kontakt təsdiqlənməmiş kimi əlavə olunur.)")
            self.book.add(contact, verified=verified)
        except (PyEncryptError, OSError) as exc:
            messagebox.showerror("Kart əlavə olunmadı", str(exc))
            return False
        self._refresh_all_contacts()
        if self.client is not None:
            self.client.refresh_contacts()
        return True

    def export_card(self):
        path = filedialog.asksaveasfilename(title="Açıq kartı saxla", defaultextension=".json",
                                            initialfile=f"{self.identity.name}.card.json")
        if path:
            Path(path).write_text(self.identity.card.to_json(), encoding="utf-8")
            messagebox.showinfo("Kart saxlanıldı", f"{path}\n\nBu faylı paylaşmaq təhlükəsizdir. "
                                                   f"Barmaq izin: {self.identity.card.fingerprint()}")

    def verify_contact(self, name: str):
        contact = self.book.get(name)
        if messagebox.askyesno("Barmaq izini təsdiqlə", f"{name}\n\n{contact.fingerprint()}\n\n"
                                                         f"Bu kod {name}-ın dediyi ilə eynidirmi?"):
            self.book.set_verified(name, True)
            self._refresh_all_contacts()
            if name == self.selected:
                self._render_chat()

    def remove_contact(self, name: str):
        if messagebox.askyesno("Kontaktı sil", f"{name} kontaktlardan silinsin?"):
            self.book.remove(name)
            if self.selected == name:
                self.selected = None
            self._refresh_all_contacts()
            if self.client is not None:
                self.client.refresh_contacts()
            self._render_chat()

    # ---------------- Söhbət keçmişi ----------------

    def _message_count(self) -> int:
        return sum(len(m) for m in self.history.values())

    def _ask_save(self, closing: bool) -> str:
        """Pəncərə: 'encrypted', 'text', 'skip' və ya 'cancel' qaytarır."""
        choice = {"value": "cancel"}
        win = ctk.CTkToplevel(self, fg_color=PANEL)
        win.title("Söhbət keçmişi")
        win.resizable(False, False)
        win.transient(self)
        body = ctk.CTkFrame(win, fg_color="transparent")
        body.pack(padx=26, pady=22)
        ctk.CTkLabel(body, text="Söhbət keçmişini saxlamaq istəyirsən?", font=self.f["h"], text_color=TEXT,
                     anchor="w").pack(fill="x")
        note = (f"{self._message_count()} mesaj var. "
                + ("Proqram bağlananda yaddaşdan silinəcək." if closing else "Fayla saxlanılacaq."))
        ctk.CTkLabel(body, text=note, font=self.f["body"], text_color=MUTED, anchor="w").pack(fill="x", pady=(4, 2))
        ctk.CTkLabel(body, text="Şifrəli fayl yalnız sənin açarın və parolunla açılır. Açıq mətni (.txt) "
                                "kompüterə girən hər kəs oxuya bilər.", font=self.f["small"], text_color=FAINT,
                     anchor="w", justify="left", wraplength=420).pack(fill="x", pady=(0, 14))

        def pick(value):
            choice["value"] = value
            win.destroy()

        self._primary(body, "Şifrəli saxla (tövsiyə olunur)", lambda: pick("encrypted")).pack(fill="x")
        row = ctk.CTkFrame(body, fg_color="transparent")
        row.pack(fill="x", pady=(8, 0))
        row.grid_columnconfigure((0, 1, 2), weight=1, uniform="b")
        self._secondary(row, "Açıq mətn (.txt)", lambda: pick("text")).grid(row=0, column=0, sticky="ew", padx=(0, 4))
        self._secondary(row, "Saxlama" if closing else "Ləğv et",
                        lambda: pick("skip" if closing else "cancel")).grid(row=0, column=1, sticky="ew", padx=4)
        if closing:
            self._secondary(row, "Bağlama", lambda: pick("cancel")).grid(row=0, column=2, sticky="ew", padx=(4, 0))
        win.protocol("WM_DELETE_WINDOW", lambda: pick("cancel"))
        win.bind("<Escape>", lambda _e: pick("cancel"))
        win.update_idletasks()
        x = self.winfo_rootx() + (self.winfo_width() - win.winfo_width()) // 2
        y = self.winfo_rooty() + (self.winfo_height() - win.winfo_height()) // 3
        win.geometry(f"+{max(x, 0)}+{max(y, 0)}")
        self._save_dialog = win
        win.after(50, win.grab_set)
        self.wait_window(win)
        self._save_dialog = None
        return choice["value"]

    def save_history(self, mode: str, path: str | None = None) -> bool:
        stamp = time.strftime("%Y-%m-%d_%H-%M")
        if path is None:
            if mode == "encrypted":
                path = filedialog.asksaveasfilename(title="Şifrəli keçmişi saxla", defaultextension=".pye",
                                                    initialfile=f"sohbet-{stamp}.pye",
                                                    filetypes=[("DeadLine", "*.pye")])
            else:
                if not messagebox.askyesno("Açıq mətn", "Fayl şifrəsiz olacaq və mesajları kompüterə girən "
                                                        "hər kəs oxuya biləcək. Davam edilsin?"):
                    return False
                path = filedialog.asksaveasfilename(title="Keçmişi mətn kimi saxla", defaultextension=".txt",
                                                    initialfile=f"sohbet-{stamp}.txt",
                                                    filetypes=[("Mətn", "*.txt")])
        if not path:
            return False
        try:
            if mode == "encrypted":
                chat_history.save_encrypted(Path(path), self.identity, self.history)
            else:
                chat_history.save_text(Path(path), self.identity.name, self.history)
        except (PyEncryptError, OSError) as exc:
            messagebox.showerror("Saxlanılmadı", str(exc))
            return False
        self.unsaved = 0
        return True

    def save_history_dialog(self):
        if not self._message_count():
            self.banner.configure(text="Saxlanılacaq mesaj yoxdur.", text_color=MUTED)
            return
        mode = self._ask_save(closing=False)
        if mode in ("encrypted", "text") and self.save_history(mode):
            self.banner.configure(text="Söhbət keçmişi saxlanıldı.", text_color=ACCENT)

    def open_history(self, path: str | None = None):
        path = path or filedialog.askopenfilename(title="Söhbət keçmişi", filetypes=[("DeadLine", "*.pye")])
        if not path:
            return
        try:
            loaded = chat_history.load(Path(path), self.identity)
        except (PyEncryptError, OSError) as exc:
            messagebox.showerror("Keçmiş açılmadı", str(exc))
            return
        added = chat_history.merge(self.history, loaded)
        known = {c.name for c in self.book.all()}
        hidden = [n for n in loaded if n not in known]
        text = f"Keçmişdən {added} mesaj yükləndi."
        if hidden:
            text += f" Kontaktlarında olmayanlar göstərilmir: {', '.join(hidden)}."
        if self.selected is None:
            first = next((n for n in loaded if n in known), None)
            if first:
                self.select_contact(first)
        else:
            self._render_chat()
        self.banner.configure(text=text, text_color=ACCENT)

    def _on_close(self):
        if self.identity is not None and self.unsaved:
            mode = self._ask_save(closing=True)
            if mode == "cancel":
                return
            if mode in ("encrypted", "text") and not self.save_history(mode):
                return
        if self.client is not None:
            self.client.stop()
        self.identity = None
        self.destroy()


def main(home: Path = DEFAULT_HOME):
    App(home).mainloop()


if __name__ == "__main__":
    main()
