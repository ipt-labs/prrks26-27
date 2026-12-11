# ЛР1, завдання 1 — практичні нотатки (дослідження TLS-з'єднання)

**Дата і час досліджень:** 11 грудня 2026 р., 10:49–10:51 EET (UTC+2), за системним годинником macOS 26.5.
**Засоби:** OpenSSL 3.6.1 (27 Jan 2026, Homebrew, `/opt/homebrew/opt/openssl@3/bin/openssl`) — `s_client` (`-showcerts`, `-trace`, `-tls1_2`, `-tls1`, `-tls1_1`, `-status`), `x509`, `verify`, `ocsp`; `curl` (HTTP-заголовки); `security` (системне сховище кореневих сертифікатів macOS). Wireshark не використовувався: `-trace` виводить ті самі повідомлення handshake. Оскільки OpenSSL сам є кінцевою стороною з'єднання, він показує і розшифрований вміст записів TLS 1.3 (див. §4.1).

Усі значення нижче взято з файлів у цій теці. Значення не вигадувались і не доповнювались з пам'яті.

## 0. Обрані ресурси та обґрунтування

| Ресурс | Чим відрізняється |
|---|---|
| **www.google.com** | ECDSA P-256, власний CA Google Trust Services, **постквантовий гібридний обмін X25519MLKEM768**, AES-256-GCM; досі приймає TLS 1.0/1.1 |
| **privatbank.ua** | **RSA-2048**, CA Amazon, сертифікат виданий на `pb.ua`, а `privatbank.ua` є лише в SAN; класичний X25519, AES-128-GCM; є OCSP URL |
| **kpi.ua** | ECDSA P-256, CA Let's Encrypt (ланцюжок із 4 сертифікатів, крос-підписи ISRG), X25519, AES-256-GCM; HSTS віддається лише на HTTP-редиректі |

Обґрунтування одним реченням: ресурси відрізняються типом ключа сервера (ECDSA та RSA), центром сертифікації (GTS, Amazon, Let's Encrypt), групою обміну ключами (постквантова гібридна та класична X25519) і політикою щодо застарілих версій TLS, тому їх можна змістовно порівняти.

Перевірені, але не взяті кандидати (з одного тестового прогону, у файли не збережено): cloudflare.com (GTS WE1, X25519MLKEM768, тобто як у Google), diia.gov.ua та www.wikipedia.org (Let's Encrypt YE1, тобто як у kpi.ua), github.com (Sectigo, ECDSA).

## 1. Перелік файлів-артефактів

Для кожного `<host>` ∈ {`www.google.com`, `privatbank.ua`, `kpi.ua`}:

| Файл | Вміст / команда |
|---|---|
| `<host>_s_client.txt` | `openssl s_client -connect host:443 -servername host -showcerts </dev/null`: ланцюжок, версія, шифронабір, група, Verify return code |
| `<host>_chain_N.pem` | сертифікати, надіслані сервером (0 — сервера, 1… — проміжні/крос-підписані) |
| `<host>_cert_server.txt` | `openssl x509 -in <host>_chain_0.pem -noout -text` + SHA-256 відбиток |
| `<host>_cert_intermediate.txt` | коротко про кожен наступний сертифікат ланцюжка: subject/issuer/dates/basicConstraints/keyUsage/AIA/CRL DP/алгоритми |
| `<host>_trace_tls13.txt` | `s_client ... -trace` (за замовчуванням узгоджено TLS 1.3) |
| `<host>_trace_tls12.txt` | `s_client ... -tls1_2 -trace` |
| `<host>_old_versions.txt` | `s_client ... -tls1` і `-tls1_1` з `-cipher DEFAULT@SECLEVEL=0`, щоб клієнт OpenSSL сам не заборонив старі протоколи (PEM вирізано) |
| `<host>_ocsp_stapling.txt` | `s_client ... -status` (OCSP stapling) |
| `<host>_verify.txt` | `openssl verify -show_chain`: (a) CA-файл Homebrew OpenSSL; (b) корені з `/System/Library/Keychains/SystemRootCertificates.keychain` |
| `<host>_http_headers.txt` | `curl -s -D - -o /dev/null https://host/` (GET; значення cookie приховано) |
| `<host>_http_redirect.txt` | `curl -s -D - http://host/`: редирект HTTP→HTTPS і HSTS |

Спільні файли: `roots_macos_store.txt` (кореневі CA із системного сховища macOS), `san_checkhost.txt` (`openssl x509 -checkhost`), `privatbank.ua_ocsp_query.txt` (прямий OCSP-запит до відповідача Amazon).

## 2. Параметри з'єднань і сертифікатів

### 2.1. Зведена таблиця

| Параметр | www.google.com | privatbank.ua | kpi.ua |
|---|---|---|---|
| Версія TLS (за замовчуванням) | TLSv1.3 | TLSv1.3 | TLSv1.3 |
| Cipher suite TLS 1.3 | TLS_AES_256_GCM_SHA384 | TLS_AES_128_GCM_SHA256 | TLS_AES_256_GCM_SHA384 |
| Група обміну ключами TLS 1.3 | **X25519MLKEM768** (гібрид) | X25519 (253 bits) | X25519 (253 bits) |
| Підпис у CertificateVerify | ecdsa_secp256r1_sha256 | rsa_pss_rsae_sha256 | ecdsa_secp256r1_sha256 |
| Cipher suite з `-tls1_2` | ECDHE-ECDSA-CHACHA20-POLY1305 | ECDHE-RSA-AES128-GCM-SHA256 | ECDHE-ECDSA-AES256-GCM-SHA384 |
| Крива ECDHE у TLS 1.2 | x25519 | x25519 | x25519 |
| Extended master secret (1.2) | yes | yes | yes |
| TLS 1.0 / 1.1 | **приймає** (ECDHE-ECDSA-AES128-SHA) | відмова: alert protocol version (70) | відмова: alert protocol version (70) |
| Subject | CN=www.google.com | CN=pb.ua | CN=kpi.ua |
| Issuer | C=US, O=Google Trust Services, CN=WE2 | C=US, O=Amazon, CN=Amazon RSA 2048 M01 | C=US, O=Let's Encrypt, CN=YE1 |
| Serial | FC6B3A8407DB089F10D8E30C397B3E52 | 0E8D726E0EF4DDFB09A23DF22EFF00CB | 052B32EB9D35B9A946A5F4F903A7F3467CFE |
| Not Before | Nov 30 08:37:10 2026 GMT | Jan 23 00:00:00 2026 GMT | Dec 10 21:09:56 2026 GMT |
| Not After | Feb 22 08:37:09 2027 GMT | Feb 20 23:59:59 2027 GMT | Mar 10 21:09:55 2027 GMT |
| Тривалість дії (з дат) | ≈ 84 доби | ≈ 394 доби | ≈ 90 діб |
| SAN | DNS:www.google.com | DNS:pb.ua, DNS:privatbank.ua | DNS:kpi.ua |
| Відкритий ключ | id-ecPublicKey, 256 bit, P-256 (prime256v1) | rsaEncryption, 2048 bit, e=65537 | id-ecPublicKey, 256 bit, P-256 |
| Підпис сертифіката (від CA) | ecdsa-with-SHA256 | sha256WithRSAEncryption | ecdsa-with-SHA384 |
| Key Usage | critical: Digital Signature | critical: Digital Signature, Key Encipherment | critical: Digital Signature |
| Extended Key Usage | TLS Web Server Authentication | TLS Web Server Authentication | TLS Web Server Authentication |
| Basic Constraints | critical, CA:FALSE | critical, CA:FALSE | critical, CA:FALSE |
| Certificate Policies | 2.23.140.1.2.1 | 2.23.140.1.2.1 | 2.23.140.1.2.1 |
| AIA: OCSP | **немає** | http://ocsp.r2m01.amazontrust.com | **немає** |
| AIA: CA Issuers | http://i.pki.goog/we2.crt | http://crt.r2m01.amazontrust.com/r2m01.cer | http://ye1.i.lencr.org/ |
| CRL Distribution Points | http://c.pki.goog/we2/xuzt3PU9F_w.crl | http://crl.r2m01.amazontrust.com/r2m01.crl | http://ye1.c.lencr.org/127.crl |
| Вбудовані SCT (CT) | 2 | 3 | 2 |
| OCSP stapling (`-status`) | no responses sent | no responses sent | no responses sent |
| Ланцюжок, надісланий сервером | 3 серт. (leaf, WE2, GTS Root R4 крос-підп. GlobalSign) | 3 серт. (leaf, M01, Amazon Root CA 1 крос-підп. Starfield G2) | 4 серт. (leaf, YE1, Root YE крос-підп. X2, ISRG Root X2 крос-підп. X1) |
| Довірений корінь (за `openssl verify`) | GTS Root R4 (EC P-384) | Amazon Root CA 1 (RSA 2048) | ISRG Root X2 (EC P-384) |
| Verify return code | 0 (ok) | 0 (ok) | 0 (ok) |
| HSTS на HTTPS-відповіді | немає | немає | немає |
| HTTP → HTTPS | `http://` віддає 200 OK, без редиректу | 301 → https://privatbank.ua:443/ | 301 → https://kpi.ua/ + `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload` |
| SHA-256 відбиток leaf | 5C:8C:24:2E:…:84:80:3D:BB | 8B:89:C3:14:…:B5:7C:E1:79 | 6D:69:76:2C:…:71:44:E9:F3 |

Примітки до таблиці:
- Тривалість дії порахована вручну з дат Not Before / Not After, це не окремий вивід інструмента.
- `-tls1_1` для Google: OpenSSL пише `New, TLSv1.0, Cipher is ECDHE-ECDSA-AES128-SHA`, але `Protocol: TLSv1.1`. «TLSv1.0» тут означає мінімальну версію протоколу, для якої визначено цей шифронабір, а узгоджена версія — у рядку `Protocol` (файл `www.google.com_old_versions.txt`).
- HTTP 502 від `curl -sI` (HEAD) для privatbank.ua повертав балансувальник `awselb/2.0`. Запит GET дає `HTTP/2 200` (`privatbank.ua_http_headers.txt`).
- `-checkhost` (`san_checkhost.txt`): сертифікат privatbank.ua підходить для `privatbank.ua` і `pb.ua`, але не для `www.privatbank.ua`. Сертифікат Google не підходить для `google.com`, сертифікат kpi.ua — для `www.kpi.ua`.

### 2.2. Призначення параметрів (по одному реченню)

- **Версія TLS** визначає набір механізмів handshake і захисту записів. TLS 1.3 (RFC 8446) лишає тільки AEAD і (EC)DHE, а починаючи з ServerHello шифрує handshake.
- **Cipher suite** у TLS 1.3 задає лише AEAD-шифр і хеш для HKDF (`TLS_AES_256_GCM_SHA384` = AES-256-GCM + SHA-384). У TLS 1.2 до нього входять ще обмін ключами та автентифікація (`ECDHE_ECDSA_…`), RFC 8446 §B.4, RFC 5246 §A.5.
- **Група обміну ключами (supported_groups / key_share)** — це група (EC)DHE або KEM, з якої виводиться спільний секрет. Ефемерні ключі забезпечують forward secrecy.
- **Subject** — ідентифікатор власника ключа. Для вебсерверів ім'я перевіряється за SAN, а не за CN (RFC 6125, RFC 5280 §4.2.1.6).
- **Issuer** — CA, що підписав сертифікат. Його ім'я має збігатися з Subject наступного сертифіката ланцюжка (RFC 5280 §4.1.2.4).
- **Validity (Not Before / Not After)** — інтервал, поза яким сертифікат вважається недійсним (RFC 5280 §4.1.2.5). Короткі терміни (84–90 діб у GTS і LE) обмежують шкоду від компрометації ключа.
- **Serial Number** — унікальний у межах CA номер, за яким сертифікат ідентифікують у CRL та OCSP (RFC 5280 §4.1.2.2).
- **Subject Alternative Name (SAN)** — перелік DNS-імен, для яких дійсний сертифікат; клієнт звіряє з ним ім'я з SNI/URL (RFC 5280 §4.2.1.6). Приклад privatbank.ua показує, що CN (`pb.ua`) може відрізнятися від потрібного імені, а збіг дає саме SAN.
- **Алгоритм відкритого ключа** (EC P-256 / RSA-2048) визначає, яким алгоритмом сервер підписує CertificateVerify у TLS 1.3 або ServerKeyExchange у TLS 1.2.
- **Алгоритм підпису сертифіката** (ecdsa-with-SHA256/384, sha256WithRSAEncryption) — це алгоритм, яким CA підписав вміст сертифіката (RFC 5280 §4.1.1.2).
- **Key Usage / Extended Key Usage** обмежують використання ключа. `Digital Signature` дозволяє підписувати handshake, `Key Encipherment` (у RSA-сертифікаті) — старий RSA-обмін ключами TLS 1.2, а `TLS Web Server Authentication` — використання лише як сертифіката сервера (RFC 5280 §4.2.1.3, §4.2.1.12).
- **Basic Constraints CA:FALSE** забороняє використовувати leaf-сертифікат для підпису інших сертифікатів. У проміжних сертифікатів `CA:TRUE, pathlen:0` обмежує довжину ланцюжка під ними (RFC 5280 §4.2.1.9).
- **Certificate Policies 2.23.140.1.2.1** — OID політики CA/Browser Forum для сертифіката з перевіркою лише контролю над доменом (Domain Validated).
- **AIA CA Issuers** — URL, де можна завантажити сертифікат видавця, якщо сервер не надіслав проміжний. **AIA OCSP** — адреса OCSP-відповідача для онлайн-перевірки статусу (RFC 5280 §4.2.2.1, RFC 6960).
- **CRL Distribution Points** — URL списку відкликаних сертифікатів (RFC 5280 §4.2.1.13).
- **SCT (CT Precertificate SCTs)** — підписані позначки часу журналів Certificate Transparency, які доводять, що сертифікат опубліковано в публічних журналах (RFC 6962).
- **OCSP stapling (status_request)** — сервер сам вкладає в handshake свіжу OCSP-відповідь (RFC 6066 §8). Жоден із трьох серверів цього не зробив.
- **HSTS** — заголовок, що наказує браузеру ходити на домен лише через HTTPS (RFC 6797). Заголовок враховується лише тоді, коли отриманий по HTTPS (RFC 6797 §8.1), тому HSTS у HTTP-відповіді 301 від kpi.ua браузер має ігнорувати.
- **Verify return code: 0 (ok)** — ланцюжок успішно побудовано до довіреного кореня, підписи й терміни дії коректні.

### 2.3. Фрагменти для звіту

**(а) Підсумок з'єднання Google** — `www.google.com_s_client.txt`
```
Peer signing digest: SHA256
Peer signature type: ecdsa_secp256r1_sha256
Negotiated TLS1.3 group: X25519MLKEM768
---
SSL handshake has read 3866 bytes and written 1625 bytes
Verification: OK
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Server public key is 256 bit
This TLS version forbids renegotiation.
Verify return code: 0 (ok)
```

**(б) Підсумок з'єднання ПриватБанку** — `privatbank.ua_s_client.txt`
```
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Peer Temp Key: X25519, 253 bits
---
SSL handshake has read 4322 bytes and written 1608 bytes
Verification: OK
---
New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256
Protocol: TLSv1.3
Server public key is 2048 bit
Verify return code: 0 (ok)
```

**(в) Підсумок з'єднання КПІ** — `kpi.ua_s_client.txt`
```
Peer signature type: ecdsa_secp256r1_sha256
Peer Temp Key: X25519, 253 bits
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Server public key is 256 bit
Verify return code: 0 (ok)
```

**(г) Ланцюжок Google** — `www.google.com_s_client.txt`
```
Certificate chain
 0 s:CN=www.google.com
   i:C=US, O=Google Trust Services, CN=WE2
   a:PKEY: EC, (prime256v1); sigalg: ecdsa-with-SHA256
   v:NotBefore: Nov 30 08:37:10 2026 GMT; NotAfter: Feb 22 08:37:09 2027 GMT
 1 s:C=US, O=Google Trust Services, CN=WE2
   i:C=US, O=Google Trust Services LLC, CN=GTS Root R4
   a:PKEY: EC, (prime256v1); sigalg: ecdsa-with-SHA384
 2 s:C=US, O=Google Trust Services LLC, CN=GTS Root R4
   i:C=BE, O=GlobalSign nv-sa, OU=Root CA, CN=GlobalSign Root CA
   a:PKEY: EC, (secp384r1); sigalg: sha256WithRSAEncryption
```

**(д) Сертифікат privatbank.ua (RSA, SAN, AIA з OCSP)** — `privatbank.ua_cert_server.txt`
```
        Signature Algorithm: sha256WithRSAEncryption
        Issuer: C=US, O=Amazon, CN=Amazon RSA 2048 M01
        Validity
            Not Before: Jan 23 00:00:00 2026 GMT
            Not After : Feb 20 23:59:59 2027 GMT
        Subject: CN=pb.ua
            Public Key Algorithm: rsaEncryption
                Public-Key: (2048 bit)
            X509v3 Subject Alternative Name:
                DNS:pb.ua, DNS:privatbank.ua
            X509v3 Key Usage: critical
                Digital Signature, Key Encipherment
            Authority Information Access:
                OCSP - URI:http://ocsp.r2m01.amazontrust.com
                CA Issuers - URI:http://crt.r2m01.amazontrust.com/r2m01.cer
```
(рядки вибрано з різних місць файлу, відступи збережено)

**(е) Сертифікат Google (ECDSA, EKU, AIA без OCSP, CRL, SCT)** — `www.google.com_cert_server.txt`
```
        Subject: CN=www.google.com
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                ASN1 OID: prime256v1
                NIST CURVE: P-256
            X509v3 Extended Key Usage:
                TLS Web Server Authentication
            Authority Information Access:
                CA Issuers - URI:http://i.pki.goog/we2.crt
            X509v3 CRL Distribution Points:
                  URI:http://c.pki.goog/we2/xuzt3PU9F_w.crl
            CT Precertificate SCTs:
                Signed Certificate Timestamp:
                    Version   : v1 (0x0)
                    Log ID    : ED:DA:EB:81:5C:63:21:34:49:B4:7B:E5:07:79:05:AB:
                    Timestamp : Nov 30 09:37:11.813 2026 GMT
```

**(є) Відмова в TLS 1.0 (privatbank.ua; для kpi.ua те саме)** — `privatbank.ua_old_versions.txt`
```
...:error:0A00042E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version:ssl/record/rec_layer_s3.c:918:SSL alert number 70
CONNECTED(00000006)
New, (NONE), Cipher is (NONE)
Protocol: TLSv1
```
**Google приймає TLS 1.0** — `www.google.com_old_versions.txt`
```
Peer Temp Key: X25519, 253 bits
New, TLSv1.0, Cipher is ECDHE-ECDSA-AES128-SHA
Protocol: TLSv1
Secure Renegotiation IS supported
    Verify return code: 0 (ok)
    Extended master secret: yes
```

**(ж) HSTS лише в HTTP-редиректі kpi.ua** — `kpi.ua_http_redirect.txt`
```
HTTP/1.1 301 Moved Permanently
Location: https://kpi.ua/
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
```

## 3. Ланцюжки сертифікації та довірені корені

Сервер надсилає leaf і проміжні сертифікати, але самоподписаний корінь зазвичай не надсилає (RFC 8446 §4.4.2, RFC 5246 §7.4.2: самоподписаний корінь «MAY be omitted»). Клієнт бере корінь зі свого сховища довіри. У всіх трьох випадках сервер надсилає крос-підписану копію кореня (підписану іншим, старішим коренем). Це потрібно для старих клієнтів, у яких нового кореня ще немає. Сучасний клієнт зупиняється на самоподписаному корені зі свого сховища: `openssl verify` показує глибину 2 для Google і ПриватБанку та глибину 3 для КПІ, а не повну довжину надісланого ланцюжка.

| Ресурс | Побудований ланцюжок (`<host>_verify.txt`) | Довірений корінь (`roots_macos_store.txt`) | Що ще надіслав сервер |
|---|---|---|---|
| www.google.com | CN=www.google.com → WE2 (EC P-256, `CA:TRUE, pathlen:0`, до Feb 20 2029) → **GTS Root R4** | самоподписаний, EC P-384, ecdsa-with-SHA384, Jun 22 2016 – Jun 22 2036 | GTS Root R4, крос-підписаний GlobalSign Root CA (до Jan 28 2028) |
| privatbank.ua | CN=pb.ua → Amazon RSA 2048 M01 (RSA 2048, `pathlen:0`, до Aug 23 2030) → **Amazon Root CA 1** | самоподписаний, RSA 2048, sha256WithRSAEncryption, May 26 2015 – Jan 17 2038 | Amazon Root CA 1, крос-підписаний Starfield Services Root CA – G2 |
| kpi.ua | CN=kpi.ua → YE1 (EC P-384, `pathlen:0`, до Sep 2 2028) → Root YE (крос-підп. X2) → **ISRG Root X2** | самоподписаний, EC P-384, ecdsa-with-SHA384, Sep 4 2020 – Sep 17 2040 | ISRG Root X2, крос-підписаний ISRG Root X1 (RSA 4096) |

Де довірений корінь: ланцюжок успішно перевірено двічі — (a) з CA-файлом Homebrew OpenSSL (`OPENSSLDIR: "/opt/homebrew/etc/openssl@3"`) і (b) з коренями системного сховища macOS `/System/Library/Keychains/SystemRootCertificates.keychain`. Усі три корені (GTS Root R4, Amazon Root CA 1, ISRG Root X2) є в цьому сховищі як самоподписані (`subject == issuer` у `roots_macos_store.txt`).

Фрагмент — `kpi.ua_verify.txt`:
```
## b) macOS system roots (security find-certificate -a -p SystemRootCertificates.keychain)
kpi.ua_chain_0.pem: OK
Chain:
depth=0: CN=kpi.ua (untrusted)
depth=1: C=US, O=Let's Encrypt, CN=YE1 (untrusted)
depth=2: C=US, O=ISRG, CN=Root YE (untrusted)
depth=3: C=US, O=Internet Security Research Group, CN=ISRG Root X2
```
(`untrusted` = сертифікат надійшов від сервера і сам довіри не має. Довірений лише останній, взятий зі сховища.)

**Перевірка статусу відкликання:**
- Жоден сервер не надіслав OCSP stapling (`OCSP responses: no responses sent` у `*_ocsp_stapling.txt`).
- У сертифікатах Google і Let's Encrypt у полі AIA немає OCSP URL, є лише CRL DP. Отже, статус для них перевіряється через CRL.
- Для privatbank.ua OCSP URL є. Прямий запит повернув `Cert Status: good` — `privatbank.ua_ocsp_query.txt`:
```
Response verify OK
    OCSP Response Status: successful (0x0)
    Produced At: Dec 10 21:37:50 2026 GMT
      Serial Number: 0E8D726E0EF4DDFB09A23DF22EFF00CB
    Cert Status: good
    This Update: Dec 10 21:21:00 2026 GMT
    Next Update: Dec 17 20:21:00 2026 GMT
```
(у тому ж файлі є `WARNING: no nonce in response`: відповідь попередньо згенерована і кешована, тобто не прив'язана до конкретного запиту)

## 4. Handshake за отриманими трейсами

### 4.1. TLS 1.3 (`<host>_trace_tls13.txt`)

Як читати трейс: `-trace` друкує і зовнішній заголовок запису (`Content Type = ApplicationData (23)`), і **розшифрований** вміст (`Inner Content Type = Handshake (22)`), бо OpenSSL сам є кінцевою стороною з'єднання. Сторонній спостерігач (Wireshark) побачив би після ServerHello лише записи типу ApplicationData. Тому `EncryptedExtensions`, `Certificate`, `CertificateVerify` і `Finished` у TLS 1.3 передаються зашифрованими (RFC 8446 §2, §5.2).

Послідовність (однакова для всіх трьох; HelloRetryRequest не було):

1. **ClientHello** (відкрито). `Version = TLS 1.0 (0x301)` у заголовку запису і `client_version=0x303 (TLS 1.2)` залишено для сумісності (legacy). Справжні версії клієнт пропонує в розширенні `supported_versions` (TLS 1.3, TLS 1.2), RFC 8446 §4.1.2, §4.2.1. Інші поля:
   - `cipher_suites`: три набори TLS 1.3 і набори TLS 1.2;
   - `supported_groups`: X25519MLKEM768, x25519, P-256, x448, P-384, P-521, ffdhe2048, ffdhe3072;
   - `signature_algorithms`: від ML-DSA, ECDSA, Ed25519 до RSA-PSS і PKCS#1;
   - `key_share`: **одразу два ключі** — X25519MLKEM768 (1216 байт) і x25519 (32 байти). Це дозволяє обійтися одним RTT (§4.2.8);
   - `psk_key_exchange_modes: psk_dhe_ke`;
   - **SNI** `server_name` передається у відкритому вигляді (видно в hex-дампі: `.....kpi.ua`, `kpi.ua_trace_tls13.txt`, рядок 55), RFC 6066 §3.
2. **ServerHello** (відкрито): обраний `cipher_suite`, `supported_versions = TLS 1.3 (772)`, `key_share` сервера з однією обраною групою. `session_id` повторює клієнтський (режим сумісності з middlebox, RFC 8446 §D.4), так само як і фіктивний запис `ChangeCipherSpec`.
3. **EncryptedExtensions** (зашифровано handshake-ключами): у Google порожнє (`No extensions`), у privatbank.ua і kpi.ua — підтвердження `server_name`.
4. **Certificate** (зашифровано): ланцюжок `certificate_list` (3 або 4 `ASN.1Cert`).
5. **CertificateVerify** (зашифровано): підпис закритим ключем сервера над хешем транскрипту handshake (від ClientHello до Certificate). Цим сервер доводить, що володіє ключем із сертифіката (RFC 8446 §4.4.3). Google і kpi.ua: `ecdsa_secp256r1_sha256 (0x0403)`. privatbank.ua: `rsa_pss_rsae_sha256 (0x0804)`, Length=260 (для RSA-2048 підпис має 256 байт).
6. **Finished** сервера, потім **Finished** клієнта: HMAC над транскриптом із ключем finished_key. Підтверджує цілісність усього handshake, зокрема те, що параметри не підмінили (захист від downgrade), RFC 8446 §4.4.4. Довжина 48 байт для `…_SHA384` (Google, kpi.ua) і 32 байти для `…_SHA256` (privatbank.ua) дорівнює довжині виходу хеша набору.
7. Після цього `s_client` одразу закрив з'єднання (`Alert … close notify`). NewSessionTicket TLS 1.3 у трейсах **не зафіксовано**: сервер надсилає його вже після handshake, а клієнт до того часу закрив з'єднання.

Фрагмент **ClientHello** — `www.google.com_trace_tls13.txt` (довгі hex-значення обрізано):
```
        extension_type=supported_groups(10), length=18
          X25519MLKEM768 (4588)
          ecdh_x25519 (29)
          secp256r1 (P-256) (23)
        ...
        extension_type=supported_versions(43), length=5
          TLS 1.3 (772)
          TLS 1.2 (771)
        extension_type=psk_key_exchange_modes(45), length=2
          psk_dhe_ke (1)
        extension_type=key_share(51), length=1258
            NamedGroup: X25519MLKEM768 (4588)
            key_exchange:  (len=1216): 9C096683A8C75E56...
            NamedGroup: ecdh_x25519 (29)
            key_exchange:  (len=32): 9B23284E686747472C48...
```

Фрагмент **ServerHello + зашифровані повідомлення** — `www.google.com_trace_tls13.txt`:
```
    ServerHello, Length=1206
      server_version=0x303 (TLS 1.2)
      cipher_suite {0x13, 0x02} TLS_AES_256_GCM_SHA384
        extension_type=key_share(51), length=1124
            NamedGroup: X25519MLKEM768 (4588)
            key_exchange:  (len=1120): 42F908716C8C8E8A...
        extension_type=supported_versions(43), length=2
            TLS 1.3 (772)
...
  Content Type = ApplicationData (23)
  Inner Content Type = Handshake (22)
    EncryptedExtensions, Length=2
    Certificate, Length=2482
    CertificateVerify, Length=75
      Signature Algorithm: ecdsa_secp256r1_sha256 (0x0403)
    Finished, Length=48
```

Фрагмент **ServerHello з класичним X25519** — `privatbank.ua_trace_tls13.txt` (у `kpi.ua_trace_tls13.txt` так само, але з `{0x13, 0x02}`):
```
    ServerHello, Length=118
      cipher_suite {0x13, 0x01} TLS_AES_128_GCM_SHA256
        extension_type=supported_versions(43), length=2
            TLS 1.3 (772)
        extension_type=key_share(51), length=36
            NamedGroup: ecdh_x25519 (29)
            key_exchange:  (len=32): 45A4A60C15902420...
```

**Висновок щодо гібрида (перевірено).** Клієнт в усіх трьох випадках запропонував однаковий набір груп і key_share. **Лише Google обрав X25519MLKEM768** (`Negotiated TLS1.3 group: X25519MLKEM768`). privatbank.ua і kpi.ua обрали класичний x25519 із вже надісланої другої частки (`Peer Temp Key: X25519, 253 bits`), тому HelloRetryRequest не знадобився. Розміри частки в гібриді: від клієнта 1216 байт = ключ інкапсуляції ML-KEM-768 (1184) + X25519 (32); від сервера 1120 байт = шифротекст ML-KEM-768 (1088) + X25519 (32). Розміри компонентів наведено за draft-ietf-tls-ecdhe-mlkem / FIPS 203, суми збігаються з трейсом.

### 4.2. TLS 1.2 для порівняння (`<host>_trace_tls12.txt`)

Послідовність (2-RTT, RFC 5246 §7.3): ClientHello → **ServerHello → Certificate → ServerKeyExchange → ServerHelloDone** → ClientKeyExchange → ChangeCipherSpec → Finished (клієнт) → NewSessionTicket → ChangeCipherSpec → Finished (сервер).

Головна відмінність: тут `Certificate` і `ServerKeyExchange` мають `Content Type = Handshake (22)`, тобто передаються **відкрито**, і ланцюжок сертифікатів бачить будь-який спостерігач. Сервер автентифікується підписом у **ServerKeyExchange**: підписуються client_random, server_random і параметри ECDHE (RFC 5246 §7.4.3, RFC 8422 §5.4), а не весь транскрипт, як у TLS 1.3. Finished має 12 байт (verify_data_length за замовчуванням, RFC 5246 §7.4.9). Усі три сервери узгодили `extended_master_secret` (RFC 7627), тобто master secret прив'язано до хешу сесії.

Фрагмент — `www.google.com_trace_tls12.txt`:
```
    ServerHello, Length=59
      cipher_suite {0xCC, 0xA9} TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        extension_type=extended_master_secret(23), length=0
...
  Content Type = Handshake (22)
    Certificate, Length=2475
      certificate_list, length=2472
...
    ServerKeyExchange, Length=112
      KeyExchangeAlgorithm=ECDHE
        named_curve: ecdh_x25519 (29)
        point (len=32): 7028C75882E5572A736E1C7227D2D29755FC9B29...
      Signature Algorithm: ecdsa_secp256r1_sha256 (0x0403)
    ServerHelloDone, Length=0
    ClientKeyExchange, Length=33
      KeyExchangeAlgorithm=ECDHE
```
privatbank.ua у TLS 1.2: `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, ServerKeyExchange `rsa_pss_rsae_sha256`, Length=296. kpi.ua: `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`.

### 4.3. Як забезпечуються три властивості (на основі трейсів)

**Автентифікація сервера** (два кроки, обидва обов'язкові):
1. Клієнт перевіряє ланцюжок з повідомлення `Certificate` до довіреного кореня. Він звіряє підписи, терміни дії, Basic Constraints/KU/EKU, а також ім'я з SNI проти SAN (`Verification: OK`, `Verify return code: 0 (ok)`; RFC 5280 §6, RFC 6125).
2. Сервер доводить володіння закритим ключем із сертифіката:
   - у TLS 1.3 — підписом **CertificateVerify** над хешем транскрипту (RFC 8446 §4.4.3). Транскрипт включає обидва key_share, тому підпис прив'язує сертифікат саме до цього обміну ключами;
   - у TLS 1.2 — підписом параметрів ECDHE у **ServerKeyExchange** (RFC 5246 §7.4.3).

   Без цього кроку сертифікат, що є публічними даними, міг би пред'явити будь-хто.

**Узгодження параметрів:** клієнт перелічує можливості, сервер обирає по одному значенню:

| Що пропонує клієнт (ClientHello) | Що обирає сервер (ServerHello) |
|---|---|
| `supported_versions` | версію |
| `cipher_suites` | шифронабір |
| `supported_groups` / `key_share` | групу |
| `signature_algorithms` | алгоритм підпису (видно в CertificateVerify) |

Цілісність узгодження захищена Finished (HMAC над усім транскриптом), тому підміна ClientHello посередником призведе до розриву з'єднання (RFC 8446 §4.4.4). Крім того, ServerHello.random у TLS 1.3 містить маркер захисту від downgrade на випадок відкату до 1.2 (§4.1.3).

**Формування ключового матеріалу:**
- **TLS 1.3** (RFC 8446 §7.1, HKDF — RFC 5869). Спільний секрет `(EC)DHE` береться з key_share:
  - для x25519 — результат X25519 (privatbank.ua, kpi.ua);
  - для X25519MLKEM768 (Google) — конкатенація спільного секрету ML-KEM-768 (сервер інкапсулює секрет під ключ клієнта) і спільного секрету X25519 (draft-ietf-tls-ecdhe-mlkem). Секрет захищений, доки стійкий хоча б один із компонентів.

  Далі працює ланцюг HKDF з хешем набору (SHA-384 для `TLS_AES_256_GCM_SHA384`, SHA-256 для `TLS_AES_128_GCM_SHA256`): `Early Secret = HKDF-Extract(0, 0)` → `Derive-Secret(·,"derived")` → `Handshake Secret = HKDF-Extract(·, (EC)DHE)`. З нього виводяться `client/server_handshake_traffic_secret`, ними шифруються EncryptedExtensions…Finished. Потім `Master Secret` → `client/server_application_traffic_secret_0` для даних. Кожен секрет прив'язаний до хешу транскрипту, а ключ і IV AEAD отримують через `HKDF-Expand-Label(secret,"key"/"iv")` (§7.3). Ключі ефемерні, тож забезпечено forward secrecy.
- **TLS 1.2** (RFC 5246 §8.1, RFC 7627). `pre_master_secret` = результат ECDHE x25519 з ServerKeyExchange/ClientKeyExchange. За EMS `master_secret = PRF(pms, "extended master secret", session_hash)`, з нього `key_block = PRF(master_secret, "key expansion", server_random + client_random)` → ключі/IV. PRF базується на хеші з шифронабору (SHA-256 для `…_SHA256`, SHA-384 для `…_SHA384`).

## 5. Що не вдалося або має обмеження

- **OCSP stapling** не отримано від жодного сервера (`no responses sent`). Це поведінка серверів, а не помилка. Для privatbank.ua статус перевірено прямим OCSP-запитом (`good`).
- **HSTS:** жоден із трьох ресурсів не повертає `Strict-Transport-Security` у HTTPS-відповіді на `/`. У kpi.ua заголовок є лише в HTTP 301, а такий заголовок браузер має ігнорувати (RFC 6797 §8.1). Чи є домени в HSTS preload list, **не встановлено**: API hstspreload.org повернув `"status": "unknown"` навіть для google.com, тому результат визнано ненадійним і файл не збережено.
- **NewSessionTicket TLS 1.3** не потрапив у трейс, бо `s_client` закрив з'єднання одразу після handshake (`</dev/null`).
- **Імена CT-журналів** за Log ID не розшифровувались, у таблиці лише кількість SCT. Підписи SCT окремо не перевірялись.
- **Wireshark/tshark** не використовувались (за умовою). Тому немає знімка «зовнішнього» вигляду зашифрованих записів TLS 1.3, і це пояснено на підставі заголовків записів у `-trace` (§4.1).
- **Різні IP:** кожен запуск `s_client` до Google з'єднувався з іншою IP-адресою (142.251.x.119). Параметри TLS у всіх запусках збігалися.

## 6. Джерела

1. RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3. https://www.rfc-editor.org/rfc/rfc8446
2. RFC 5246 — The TLS Protocol Version 1.2. https://www.rfc-editor.org/rfc/rfc5246
3. RFC 5869 — HMAC-based Extract-and-Expand Key Derivation Function (HKDF). https://www.rfc-editor.org/rfc/rfc5869
4. RFC 7627 — TLS Session Hash and Extended Master Secret Extension. https://www.rfc-editor.org/rfc/rfc7627
5. RFC 8422 — ECC Cipher Suites for TLS 1.2 and Earlier. https://www.rfc-editor.org/rfc/rfc8422
6. RFC 5280 — Internet X.509 PKI Certificate and CRL Profile. https://www.rfc-editor.org/rfc/rfc5280
7. RFC 6125 — Representation and Verification of Domain-Based Application Service Identity. https://www.rfc-editor.org/rfc/rfc6125
8. RFC 6066 — TLS Extensions (SNI, status_request). https://www.rfc-editor.org/rfc/rfc6066
9. RFC 6960 — Online Certificate Status Protocol (OCSP). https://www.rfc-editor.org/rfc/rfc6960
10. RFC 6962 — Certificate Transparency. https://www.rfc-editor.org/rfc/rfc6962
11. RFC 6797 — HTTP Strict Transport Security (HSTS). https://www.rfc-editor.org/rfc/rfc6797
12. RFC 8996 — Deprecating TLS 1.0 and TLS 1.1. https://www.rfc-editor.org/rfc/rfc8996
13. RFC 7905 — ChaCha20-Poly1305 Cipher Suites for TLS. https://www.rfc-editor.org/rfc/rfc7905
14. draft-ietf-tls-ecdhe-mlkem — Post-quantum hybrid ECDHE-MLKEM Key Agreement for TLS 1.3. https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/
15. NIST FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM). https://csrc.nist.gov/pubs/fips/203/final
16. CA/Browser Forum Baseline Requirements (OID 2.23.140.1.2.1 — Domain Validated). https://cabforum.org/working-groups/server/baseline-requirements/
17. OpenSSL 3.6 manual — openssl-s_client(1), openssl-x509(1), openssl-verify(1), openssl-ocsp(1). https://docs.openssl.org/3.6/man1/
