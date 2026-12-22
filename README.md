# DeadLine

Python ilə yazılmış hibrid şifrələmə aləti. Fayl və mətnləri şifrələyir, imzalayır, iki nəfər arasında
**uçdan-uca şifrəli real-time chat** qurur. CLI, masaüstü proqram (.exe) və brauzer versiyası var.

**Canlı:** brauzer versiyası və rele server — https://deadline.deadline-chat.workers.dev

> **Təhsil layihəsidir.** Burada istifadə olunan alqoritmlər standartdır (AES-256-GCM, X25519, Ed25519,
> RSA-OAEP, HKDF), lakin layihə müstəqil təhlükəsizlik auditindən keçməyib. Həqiqətən həssas məlumat üçün
> yoxlanılmış alətlərdən istifadə et: **Signal** (yazışma), **age** və ya **GPG** (fayllar).

## Nə edir

| Bölmə | İmkanlar |
|---|---|
| Açarlar | RSA-3072 + Ed25519 + X25519, gizli açarlar parolla şifrələnmiş saxlanılır |
| Fayl/mətn | AES-256-GCM, 64 KiB-lıq hissələrlə (böyük fayllar yaddaşı doldurmur), bir neçə alıcı |
| İmza | Ed25519, göndərənin kim olduğunu və məzmunun dəyişmədiyini sübut edir |
| Kontaktlar | Açıq kart idxalı (fayl və ya mətni yapışdırmaqla), barmaq izi ilə təsdiq, açar dəyişəndə MITM xəbərdarlığı |
| Chat | Rele server üzərindən real-time, forward secrecy, replay qorunması, uzunluğun gizlədilməsi |
| Keçmiş | Bağlananda soruşur: şifrəli (.pye, yalnız sən açırsan) və ya açıq mətn (.txt) saxla |
| Brauzer | `deadline`: eyni chat brauzerdə (WebCrypto), masaüstü proqramla qarşılıqlı yazışır |
| GUI | İki panel: **"Şəbəkədə görünən"** (şifrəli trafik) və **"Sənin gördüyün"** (açılmış mesajlar) |

## Hazır proqram (Windows)

`DeadLine.exe` faylını aç. Python quraşdırmaq lazım deyil, server ünvanı (`wss://deadline…/ws`) artıq içindədir.

> `.exe` imzasızdır, ona görə Windows ilk dəfə "Windows protected your PC" deyə bilər:
> **More info → Run anyway**. Faylı yalnız bu layihənin rəsmi buraxılışından (GitHub Releases) yüklə.

`.exe`-ni özün yığmaq üçün:

```powershell
pip install pyinstaller
pyinstaller --noconfirm --onefile --windowed --name DeadLine --icon packaging/icon.ico --collect-data customtkinter --add-data "pyencrypt/assets/icon.ico;pyencrypt/assets" --distpath dist --workpath build packaging/app.py
```

## Quraşdırma (Python)

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -e .[test]
```

## İstifadə (CLI)

```powershell
pyencrypt init --name Ali                 # açarları yarat (parol soruşulur)
pyencrypt card -o ali.card.json           # açıq kartını ixrac et, dostuna göndər
pyencrypt fingerprint                     # barmaq izini göstər
pyencrypt contacts add leyla.card.json    # dostunun kartını əlavə et
pyencrypt contacts verify Leyla           # barmaq izini telefonda müqayisə etdikdən sonra

pyencrypt encrypt -r Leyla -i hesabat.pdf -o hesabat.pdf.pye
pyencrypt encrypt -r Leyla -t "Salam, görüş saat 5-dədir"     # mətn → zirehli (armored) blok
pyencrypt decrypt -i hesabat.pdf.pye -o hesabat.pdf
pyencrypt info hesabat.pdf.pye            # açmadan başlığa bax: alqoritm, alıcı sayı, imza

pyencrypt relay --port 8765               # chat serveri
pyencrypt gui                             # qrafik interfeys
```

Susmaya görə hər şifrələmə **imzalanır** və **özün üçün də** nüsxə əlavə olunur (`--no-sign`, `--no-self`).
`--rsa` ilə X25519 əvəzinə RSA-OAEP istifadə olunur.

## Real-time chat

```
 Ali (GUI)  ──wss──►  Rele server  ──wss──►  Leyla (GUI)
            şifrəli      yalnız ötürür     şifrəli
```

1. Hər kəs proqramı (və ya brauzer versiyasını) açır, kartlarını mübadilə edib **barmaq izlərini telefonda müqayisə edir**.
2. "Qoşul" basır. Susmaya görə hamı ümumi `deadline` serverinə qoşulur; istəsən öz serverini işə sala bilərsən
   (`pyencrypt relay`).
3. Qoşulanda proqramlar avtomatik açar mübadiləsi edir. Hər iki tərəfdə eyni **söhbət kodu** görünür.

Bağlantı kəsiləndə (Wi-Fi dəyişdi, telefon arxa plana keçdi, server yeniləndi) proqram **özü yenidən qoşulur**
və yeni şifrəli sessiya qurur. Hər 20 saniyədən bir kiçik "ping" göndərilir: cavab gəlməsə bağlantı ölü sayılır,
server də ping-i kəsilən bağlantını ~1-2 dəqiqəyə bağlayır ki, kontaktlar səni yalançı "onlayn" görməsin.

Server yalnız **bir-birini kontakt kimi əlavə edənləri** birləşdirir: yad adam sənə mesaj göndərə və ya onlayn
olub-olmadığını görə bilmir.

## Brauzer versiyası və server (`deadline/`)

Cloudflare Workers üzərində işləyir (pulsuz plan):

- `/ws` — rele server (Durable Object, WebSocket Hibernation). Protokol Python serveri ilə eynidir.
- `/` — brauzer versiyası: açarlar **yalnız brauzerdə** yaranır (WebCrypto), parolla (PBKDF2-SHA256, 600 000
  təkrar + AES-GCM) şifrələnib `localStorage`-də saxlanılır və serverə göndərilmir.
- Sərt təhlükəsizlik başlıqları: CSP (`script-src 'self'`, inline kod yoxdur), HSTS, `frame-ancestors 'none'`,
  `no-referrer`; başqa saytlardan WebSocket qoşulması rədd olunur.

```powershell
cd deadline
npm install
npx cf dev       # lokal: http://localhost:5173
npx cf deploy    # Cloudflare-ə yerləşdir
```

**Brauzer versiyasının məhdudiyyəti:** veb-tətbiqdə JavaScript kodunu server verir. Server ələ keçirilsə, saxta kod
açarları oğurlaya bilər. Masaüstü proqramda bu risk yoxdur, ona görə həssas yazışma üçün `.exe`/Python versiyası
daha etibarlıdır. Brauzer versiyasında söhbət keçmişi yalnız `.txt` kimi yüklənir.

### Söhbət keçmişi

Server mesajları saxlamır. Proqram bağlananda keçmiş yaddaşdan silinir, ona görə proqram əvvəlcə soruşur:

- **Şifrəli saxla (tövsiyə olunur):** `.pye` faylı yalnız sənin açarın və parolunla açılır. Faylda sənin imzan da var:
  kimsə sənin açıq kartınla saxta "keçmiş" düzəldib göndərsə, proqram onu rədd edir.
- **Açıq mətn (.txt):** oxumaq rahatdır, amma faylı kompüterə girən hər kəs oxuya bilər.
- **Saxlama** və ya **Bağlama** (geri qayıt).

Saxlanmış keçmişi "Keçmişi aç…" düyməsi ilə yenidən yükləmək olar.

Rele server başqa kompüterdə olduqda TLS istifadə et:

```powershell
pyencrypt relay --host 0.0.0.0 --port 8765 --cert cert.pem --key key.pem --public-host chat.example.com:8765
```

`--public-host` klientlərin yazdığı ünvandır. Verilməsə, server sorğudakı `Host` başlığına etibar edir.

### Protokol qısaca

- **Qoşulma:** server təsadüfi `challenge` göndərir, klient onu Ed25519 açarı ilə imzalayır. Heç kim başqasının
  adından qoşulub onun mesajlarını ala bilmir. İmza serverin ünvanını da əhatə edir, ona görə saxta server
  aldığı imzanı əsl serverdə istifadə edə bilmir (v2.0.2 və əvvəlki klientlər köhnə imza ilə qəbul olunur).
- **Açar mübadiləsi:** hər sessiyada yeni müvəqqəti X25519 açarları (imzalı). `HKDF-SHA256` iki istiqamət üçün
  ayrı AES-256-GCM açarları çıxarır. Müvəqqəti açarlar dərhal silinir: **forward secrecy**.
- **Mesaj:** `sayğac + AES-GCM(256 baytlıq bloka doldurulmuş JSON)`. Sayğac ciddi yoxlanılır: təkrar göndərilən
  və ya sırası dəyişdirilmiş mesaj rədd olunur (**replay qorunması**). Təkrar göndərilən qoşulma sorğusu da,
  proqram açıq olduğu müddətdə, rədd edilir.

## Fayl formatı (`.pye`)

```
PYE1 | versiya | alqoritm | bayraqlar | alıcı sayı
     | [key_id(8) | uzunluq | bükülmüş AES açarı] × N
     | nonce prefiksi(7)
     | [u32 uzunluq | AES-GCM hissə] ...   ← başlıq hər hissədə AAD kimi yoxlanılır
```

Hər hissənin nonce-u `prefiks + sayğac + son-hissə bayrağı`dır (STREAM konstruksiyası). Bu sayədə hissələri
silmək, dəyişdirmək, yerini dəyişmək və ya faylı kəsmək dərhal aşkarlanır. Açılış uğursuz olsa, diskdə yarımçıq
fayl qalmır.

## Nədən qoruyur / nədən qorumur

**Qoruyur:**
- Trafiki dinləyən (Wi-Fi, provayder, Wireshark) yalnız şifrəli məlumat görür
- Rele serverin sahibi mesajların məzmununu oxuya bilmir
- Yolda dəyişdirilmiş, təkrar göndərilmiş və ya saxta mesajlar rədd edilir
- Gizli açar sonradan oğurlansa belə, köhnə chat sessiyaları açılmır (forward secrecy)
- Diskdəki gizli açarlar parolsuz istifadə oluna bilməz (scrypt N=2^17 + AES-256-GCM; köhnə format açılanda
  avtomatik yenilənir)
- Yad adamlar səni spam edə və ya onlayn olduğunu izləyə bilmir (qarşılıqlı kontakt qaydası)
- Şifrəsiz `ws://` yalnız localhost üçündür; internetdə proqram yalnız `wss://` (TLS) ilə qoşulur

**Qorumur:**
- Kompüterinə virus/keylogger düşübsə: ekran və klaviatura onun əlindədir
- Barmaq izini yoxlamadan kontakt əlavə etsən: saxta kart (MITM) mümkündür
- Metadata: server (və Cloudflare) kimin kiminlə nə vaxt yazışdığını görür (məzmunu yox)
- Brauzer versiyasında: serveri ələ keçirən şəxs saxta JavaScript verə bilər (yuxarıya bax)
- Açıq mətn (.txt) kimi saxlanmış söhbət keçmişi
- Zəif və ya unudulmuş parol: parol unudulsa, açarları bərpa etmək mümkün deyil

### Özün yoxla

Chat zamanı **Wireshark** ilə `tcp.port == 8765` filtrini aç. Paketlərdə yalnız GUI-nin sol panelində görünən
base64 məlumatı tapacaqsan, yazdığın mətni tapmayacaqsan. (Brauzerdə: DevTools → Network → WS.)

## Testlər

```powershell
pytest -q
```

74 test: şifrələmə/açma, hissə sərhədləri, dəyişdirilmə, kəsilmə, yerdəyişmə, imza, MITM, replay, rele
üzərindən uçdan-uca chat və s.

## Struktur

```
pyencrypt/
  keys.py        açarlar, kartlar, kontakt kitabı
  container.py   .pye formatı, şifrələmə/açma, imza
  cli.py         komanda sətri
  gui.py         qrafik interfeys (customtkinter)
  history.py     söhbət keçmişinin saxlanması
  chat/
    protocol.py  açar mübadiləsi və mesaj şifrələməsi
    relay.py     websocket rele server
    client.py    chat klienti
deadline/        Cloudflare Worker: rele server (src/) və brauzer versiyası (web/)
packaging/       .exe üçün giriş faylı və ikon
tests/
```

Açarlar susmaya görə `~/.pyencrypt/` qovluğunda saxlanılır (`PYENCRYPT_HOME` və ya `--home` ilə dəyişmək olar).
