#import "/template.typ": *
#show: report.with(number: 1, title: [Дослідження реалізацій протоколу SSL/TLS])

// ---------- Посилання: нумерація за порядком першої згадки ----------
#let acc = " (дата звернення: 11.12.2026)"
#let refs = (
  openssl: [OpenSSL 3.6 manual pages: openssl-s_client(1), openssl-x509(1), openssl-verify(1), openssl-ocsp(1). URL: https://docs.openssl.org/3.6/man1/],
  rfc9846: [RFC 9846. The Transport Layer Security (TLS) Protocol Version 1.3 (July 2026; замінює RFC 8446, RFC 5246, RFC 7627). URL: https://www.rfc-editor.org/rfc/rfc9846],
  rfc5246: [RFC 5246. The Transport Layer Security (TLS) Protocol Version 1.2 (замінено RFC 9846). URL: https://www.rfc-editor.org/rfc/rfc5246],
  rfc10024: [RFC 10024. Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3 (August 2026). URL: https://www.rfc-editor.org/rfc/rfc10024],
  rfc5280: [RFC 5280. Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile. URL: https://www.rfc-editor.org/rfc/rfc5280],
  rfc9525: [RFC 9525. Service Identity in TLS. URL: https://www.rfc-editor.org/rfc/rfc9525],
  rfc6962: [RFC 6962. Certificate Transparency. URL: https://www.rfc-editor.org/rfc/rfc6962],
  rfc6960: [RFC 6960. X.509 Internet Public Key Infrastructure Online Certificate Status Protocol — OCSP. URL: https://www.rfc-editor.org/rfc/rfc6960],
  rfc7627: [RFC 7627. Transport Layer Security (TLS) Session Hash and Extended Master Secret Extension (замінено RFC 9846). URL: https://www.rfc-editor.org/rfc/rfc7627],
  rfc8996: [RFC 8996. Deprecating TLS 1.0 and TLS 1.1. URL: https://www.rfc-editor.org/rfc/rfc8996],
  rfc9325: [RFC 9325. Recommendations for Secure Use of Transport Layer Security (TLS) and Datagram Transport Layer Security (DTLS). URL: https://www.rfc-editor.org/rfc/rfc9325],
  rfc7457: [RFC 7457. Summarizing Known Attacks on Transport Layer Security (TLS) and Datagram TLS (DTLS). URL: https://www.rfc-editor.org/rfc/rfc7457],
  chromect: [Chrome Certificate Transparency Policy. URL: https://googlechrome.github.io/CertificateTransparency/ct_policy.html],
  rfc6066: [RFC 6066. Transport Layer Security (TLS) Extensions: Extension Definitions. URL: https://www.rfc-editor.org/rfc/rfc6066],
  sc063: [CA/Browser Forum. Ballot SC063v4: Make OCSP Optional, Require CRLs, and Incentivize Automation. URL: https://cabforum.org/2023/07/14/ballot-sc063v4-make-ocsp-optional-require-crls-and-incentivize-automation/],
  leocsp: [Let's Encrypt. Ending OCSP Support in 2025. URL: https://letsencrypt.org/2024/12/05/ending-ocsp/],
  crlite: [Mozilla Hacks. CRLite: Fast, private, and comprehensive certificate revocation checking in Firefox. URL: https://hacks.mozilla.org/2025/08/crlite-fast-private-and-comprehensive-certificate-revocation-checking-in-firefox/],
  rfc6797: [RFC 6797. HTTP Strict Transport Security (HSTS). URL: https://www.rfc-editor.org/rfc/rfc6797],
  rfc6520: [RFC 6520. Transport Layer Security (TLS) and Datagram Transport Layer Security (DTLS) Heartbeat Extension. URL: https://www.rfc-editor.org/rfc/rfc6520],
  heartbleed: [The Heartbleed Bug (Codenomicon). URL: https://heartbleed.com/],
  osadv: [OpenSSL Security Advisory [07 Apr 2014]: TLS heartbeat read overrun (CVE-2014-0160). URL: https://www.openssl.org/news/secadv/20140407.txt],
  nvd: [NIST NVD. CVE-2014-0160 Detail. URL: https://nvd.nist.gov/vuln/detail/CVE-2014-0160],
  oscommit: [OpenSSL commit 96db9023 «Add heartbeat extension bounds check». URL: https://github.com/openssl/openssl/commit/96db9023b881d7cd9f379b0c154650d6c108e9a3],
  oschanges: [OpenSSL CHANGES (OpenSSL_1_1_1-stable). URL: https://github.com/openssl/openssl/blob/OpenSSL_1_1_1-stable/CHANGES],
  requests: [Requests documentation. Advanced Usage — SSL Cert Verification. URL: https://requests.readthedocs.io/en/latest/user/advanced/],
  curl: [curl man page (-k, \-\-insecure; \-\-cacert). URL: https://curl.se/docs/manpage.html],
)
#let cited = state("cited", ())
#let reg(ks) = for k in ks {
  assert(k in refs, message: "unknown ref " + k)
  cited.update(a => if k in a { a } else { a + (k,) })
}
#let num(k) = context { str(cited.get().position(x => x == k) + 1) }
// [N, M]
#let c(..keys) = {
  let ks = keys.pos()
  reg(ks)
  context {
    let a = cited.get()
    "[" + ks.map(k => str(a.position(x => x == k) + 1)).join(", ") + "]"
  }
}
// [N, §x]
#let cs(k, loc) = { reg((k,)); [\[#num(k), #loc\]] }

#set par(spacing: 0.9em)
#show figure: set block(breakable: true)
#show table: set par(justify: false)
#let small(body) = { set text(size: 9.5pt); body }
#let out(file, body, breakable: false) = block(breakable: breakable)[
  #text(size: 10pt, style: "italic")[#file]
  #v(-0.5em)
  #body
]

= Мета роботи

Дослідити параметри реальних TLS-з'єднань (версію, набори шифрів, сертифікати, ланцюжки довіри, етапи handshake), проаналізувати сучасні механізми захисту TLS, вразливість Heartbleed та наслідки вимкнення перевірки сертифіката сервера.

= Використані програмні засоби

Вимірювання виконано 11.12.2026 (10:49–10:51 EET) на macOS 26.5. Час важливий: сертифікат kpi.ua виданий 10.12.2026.

- *OpenSSL 3.6.1* (27 Jan 2026, Homebrew) #c("openssl"):
  - `s_client -connect host:443 -servername host -showcerts` — ланцюжок сертифікатів, версія, набір шифрів, група обміну, результат перевірки;
  - `s_client … -trace` та `s_client … -tls1_2 -trace` — розбір повідомлень handshake TLS 1.3 і TLS 1.2;
  - `s_client … -tls1` / `-tls1_1` з `-cipher DEFAULT@SECLEVEL=0` — перевірка підтримки застарілих версій (рівень безпеки знижено, щоб старі версії не відкидав сам клієнт);
  - `s_client … -status` — запит OCSP stapling;
  - `x509 -noout -text`, `x509 -checkhost <ім'я>` — поля сертифіката і відповідність імені хоста;
  - `verify -show_chain` — побудова ланцюжка до кореня з CA-файлом OpenSSL і з коренями macOS;
  - `ocsp -issuer … -cert … -url http://ocsp.r2m01.amazontrust.com` — прямий запит статусу сертифіката.
- *curl*: `curl -s -D - -o /dev/null https://host/` (заголовки HTTPS-відповіді) і `curl -s -D - http://host/` (редирект HTTP→HTTPS, HSTS).
- *security* (macOS): експорт кореневих сертифікатів із `/System/Library/Keychains/SystemRootCertificates.keychain`.

Wireshark не використовувався: `-trace` друкує ті самі повідомлення handshake, а оскільки OpenSSL є кінцевою стороною з'єднання, показує також розшифрований вміст записів TLS 1.3.

Досліджено три ресурси, які відрізняються типом ключа сервера, центром сертифікації та групою обміну ключами: *www.google.com* (ECDSA, Google Trust Services, постквантовий гібрид), *privatbank.ua* (RSA, Amazon) і *kpi.ua* (ECDSA, Let's Encrypt).

= Результати дослідження TLS-з'єднань

== Параметри з'єднань і сертифікатів

#figure(
  small(table(
    columns: (2.9cm, 1fr, 1fr, 1fr),
    align: left + horizon,
    inset: 4pt,
    table.header([*Параметр*], [*www.google.com*], [*privatbank.ua*], [*kpi.ua*]),
    [Версія TLS], [TLSv1.3], [TLSv1.3], [TLSv1.3],
    [Набір шифрів (TLS 1.3)], [TLS\_AES\_256\_GCM\_SHA384], [TLS\_AES\_128\_GCM\_SHA256], [TLS\_AES\_256\_GCM\_SHA384],
    [Група обміну ключами], [*X25519MLKEM768*], [X25519 (253 bits)], [X25519 (253 bits)],
    [Підпис у CertificateVerify], [ecdsa\_secp256r1\_sha256], [rsa\_pss\_rsae\_sha256], [ecdsa\_secp256r1\_sha256],
    [Набір шифрів з `-tls1_2`], [TLS\_ECDHE\_ECDSA\_WITH\_ \ CHACHA20\_POLY1305\_ \ SHA256], [TLS\_ECDHE\_RSA\_WITH\_ \ AES\_128\_GCM\_SHA256], [TLS\_ECDHE\_ECDSA\_WITH\_ \ AES\_256\_GCM\_SHA384],
    [TLS 1.0 / 1.1], [*приймає*: ECDHE-ECDSA-AES128-SHA, підпис ecdsa\_sha1], [відмова: alert protocol version (70)], [відмова: alert protocol version (70)],
    [Версія X.509 / серійний номер], [v3 / fc:6b:…:3e:52], [v3 / 0e:8d:…:00:cb], [v3 / 05:2b:…:7c:fe],
    [Subject], [CN=www.google.com], [CN=pb.ua], [CN=kpi.ua],
    [Issuer], [C=US, O=Google Trust Services, CN=WE2], [C=US, O=Amazon, CN=Amazon RSA 2048 M01], [C=US, O=Let's Encrypt, CN=YE1],
    [Not Before], [Nov 30 08:37:10 2026 GMT], [Jan 23 00:00:00 2026 GMT], [Dec 10 21:09:56 2026 GMT],
    [Not After], [Feb 22 08:37:09 2027 GMT], [Feb 20 23:59:59 2027 GMT], [Mar 10 21:09:55 2027 GMT],
    [Тривалість дії], [≈ 84 доби], [≈ 394 доби], [≈ 90 діб],
    [SAN], [DNS:www.google.com], [DNS:pb.ua, DNS:privatbank.ua], [DNS:kpi.ua],
    [Відкритий ключ], [id-ecPublicKey, 256 bit, P-256], [rsaEncryption, 2048 bit, e = 65537], [id-ecPublicKey, 256 bit, P-256],
    [Підпис сертифіката (CA)], [ecdsa-with-SHA256], [sha256WithRSAEncryption], [ecdsa-with-SHA384],
    [Key Usage], [Digital Signature], [Digital Signature, Key Encipherment], [Digital Signature],
    [EKU / Basic Constraints], table.cell(colspan: 3, align: center)[TLS Web Server Authentication / critical, CA:FALSE (у всіх трьох)],
    [AIA: OCSP], [немає], [http://ocsp.r2m01.amazontrust.com], [немає],
    [CRL Distribution Points], [http://c.pki.goog/we2/\u{200b}xuzt3PU9F\_w.crl], [http://crl.r2m01.amazontrust.com/\u{200b}r2m01.crl], [http://ye1.c.lencr.org/127.crl],
    [Вбудовані SCT (CT)], [2], [3], [2],
    [Надісланий ланцюжок], [3 сертифікати], [3 сертифікати], [4 сертифікати],
    [Довірений корінь], [GTS Root R4 (EC P-384)], [Amazon Root CA 1 (RSA 2048)], [ISRG Root X2 (EC P-384)],
    [Verify return code], [0 (ok)], [0 (ok)], [0 (ok)],
    [OCSP stapling], [no responses sent], [no responses sent], [no responses sent],
    [HSTS], [немає; `http://` віддає 200 OK без редиректу], [немає; `http://` → 301 на HTTPS], [лише у відповіді 301 через HTTP],
  )),
  caption: [Параметри TLS-з'єднань і сертифікатів серверів (тривалість дії обчислено з дат Not Before / Not After; серійні номери скорочено)],
)

*Призначення параметрів.*
- *Версія TLS* визначає механізми handshake і захисту записів. У TLS 1.3 залишено лише AEAD-шифри та обмін (EC)DHE, а handshake після ServerHello шифрується. TLS 1.3 спершу було описано в RFC 8446, тепер його замінює RFC 9846 #c("rfc9846").
- *Набір шифрів (cipher suite)* у TLS 1.3 задає тільки AEAD-алгоритм і хеш для HKDF (`TLS_AES_256_GCM_SHA384` = AES-256-GCM + SHA-384). У TLS 1.2 до нього входять ще спосіб обміну ключами та автентифікації (`ECDHE_ECDSA_…`) #c("rfc9846", "rfc5246").
- *Група обміну ключами* — група (EC)DHE або KEM, з якої виводиться спільний секрет. X25519MLKEM768 поєднує класичний X25519 і постквантовий ML-KEM-768: секрет залишається стійким, доки стійкий хоча б один компонент #c("rfc10024").
- *Версія і серійний номер* — базові поля сертифіката. Серійний номер унікальний у межах CA, і саме за ним сертифікат ідентифікують у CRL та OCSP (див. `Serial Number` в OCSP-відповіді нижче) #c("rfc5280").
- *Subject / Issuer* — власник ключа і CA, що підписав сертифікат; Issuer має збігатися з Subject наступного сертифіката ланцюжка #c("rfc5280").
- *Validity* — інтервал дійсності. Короткі терміни (84–90 діб у GTS і Let's Encrypt) обмежують шкоду від компрометації ключа без покладання на відкликання.
- *SAN* — перелік імен, для яких дійсний сертифікат; клієнт звіряє з ним ім'я з URL/SNI, а не CN #c("rfc5280", "rfc9525"). Сертифікат privatbank.ua виданий на `CN=pb.ua`, і збіг для `privatbank.ua` дає саме SAN; `x509 -checkhost` підтвердив, що `www.privatbank.ua`, `google.com` і `www.kpi.ua` ці сертифікати не покривають.
- *Алгоритм ключа* (EC P-256 / RSA-2048) визначає, чим сервер підписує CertificateVerify (TLS 1.3) або ServerKeyExchange (TLS 1.2). *Алгоритм підпису сертифіката* — чим CA підписав сам сертифікат.
- *Key Usage / EKU / Basic Constraints* обмежують використання ключа: `Digital Signature` — підпис handshake, `Key Encipherment` (лише в RSA-сертифікаті) — статичний RSA-обмін TLS 1.2, `TLS Web Server Authentication` — тільки роль сервера, `CA:FALSE` — заборона випускати інші сертифікати.
- *AIA, CRL DP* — адреси сертифіката видавця, OCSP-відповідача і списку відкликаних сертифікатів. *SCT* — підписані позначки CT-журналів, що доводять публікацію сертифіката #c("rfc6962").

== Підтвердження фрагментами виводу

#out("www.google.com_s_client.txt")[
```
Peer signature type: ecdsa_secp256r1_sha256
Negotiated TLS1.3 group: X25519MLKEM768
...
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Server public key is 256 bit
...
Verify return code: 0 (ok)
```]

#out("privatbank.ua_s_client.txt")[
```
Peer signature type: rsa_pss_rsae_sha256
Peer Temp Key: X25519, 253 bits
...
New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256
```]

#out("privatbank.ua_cert_server.txt (рядки з різних місць файлу)", breakable: true)[
```
        Version: 3 (0x2)
        Serial Number:
            0e:8d:72:6e:0e:f4:dd:fb:09:a2:3d:f2:2e:ff:00:cb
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
```]

#out("www.google.com_cert_server.txt (перший з двох SCT)")[
```
            CT Precertificate SCTs:
                Signed Certificate Timestamp:
                    Log ID    : ED:DA:EB:81:5C:63:21:34:49:B4:7B:E5:07:79:05:AB:
                    Timestamp : Nov 30 09:37:11.813 2026 GMT
```]

== Ланцюжки сертифікації

Сервер надсилає власний і проміжні сертифікати, а самопідписаний корінь клієнт бере зі свого сховища довіри #c("rfc9846"). Усі три сервери останнім надсилають копію кореня, крос-підписану старішим коренем, — для клієнтів, у яких нового кореня ще немає. `openssl verify` зупиняється на самопідписаному корені зі сховища: він замінює надіслану крос-підписану копію з тим самим Subject. Тому довжина ланцюжка не змінюється (3, 3 і 4 сертифікати), а крос-підпис сучасному клієнту не потрібен. Перевірку пройдено і з CA-файлом OpenSSL, і з коренями macOS; усі три корені присутні в `SystemRootCertificates.keychain` як самопідписані.

#figure(
  small(table(
    columns: (2.4cm, 1fr, 1fr),
    align: left + horizon,
    inset: 4pt,
    table.header([*Ресурс*], [*Побудований ланцюжок (`verify`)*], [*Що замінено коренем зі сховища*]),
    [www.google.com], [CN=www.google.com → WE2 (EC P-256, `CA:TRUE, pathlen:0`, до Feb 20 2029) → *GTS Root R4* (EC P-384, Jun 22 2016 – Jun 22 2036)], [GTS Root R4, крос-підписаний GlobalSign Root CA (до Jan 28 2028)],
    [privatbank.ua], [CN=pb.ua → Amazon RSA 2048 M01 (RSA 2048, `pathlen:0`, до Aug 23 2030) → *Amazon Root CA 1* (RSA 2048, May 26 2015 – Jan 17 2038)], [Amazon Root CA 1, крос-підписаний Starfield Services Root Certificate Authority – G2],
    [kpi.ua], [CN=kpi.ua → YE1 (EC P-384, `pathlen:0`, до Sep 2 2028) → Root YE → *ISRG Root X2* (EC P-384, Sep 4 2020 – Sep 17 2040)], [ISRG Root X2, крос-підписаний ISRG Root X1 (RSA 4096)],
  )),
  caption: [Ланцюжки сертифікації до довірених коренів],
)

#out("kpi.ua_verify.txt")[
```
## b) macOS system roots (…SystemRootCertificates.keychain)
kpi.ua_chain_0.pem: OK
Chain:
depth=0: CN=kpi.ua (untrusted)
depth=1: C=US, O=Let's Encrypt, CN=YE1 (untrusted)
depth=2: C=US, O=ISRG, CN=Root YE (untrusted)
depth=3: C=US, O=Internet Security Research Group, CN=ISRG Root X2
```]
Позначка `untrusted` означає, що сертифікат надійшов від сервера і сам довіри не має.

== Додаткові спостереження

*Застарілі версії.* Google досі приймає TLS 1.0 і TLS 1.1, причому з CBC-шифром і підписом на SHA-1; privatbank.ua і kpi.ua відповідають alert 70 (protocol version).

#out("www.google.com_old_versions.txt (-tls1)")[
```
Peer signing digest: SHA1
Peer signature type: ecdsa_sha1
Peer Temp Key: X25519, 253 bits
...
New, TLSv1.0, Cipher is ECDHE-ECDSA-AES128-SHA
Protocol: TLSv1
```]

#out("privatbank.ua_old_versions.txt (-tls1; у kpi.ua так само)")[
```
…:ssl3_read_bytes:tlsv1 alert protocol version:…:SSL alert number 70
...
New, (NONE), Cipher is (NONE)
Protocol: TLSv1
```]
Для `-tls1_1` у Google OpenSSL пише `New, TLSv1.0, Cipher is …`, але `Protocol: TLSv1.1`: «TLSv1.0» тут означає мінімальну версію, для якої визначено набір шифрів.

*Відкликання (OCSP/CRL).* Жоден сервер не надіслав OCSP stapling (`OCSP responses: no responses sent`). У сертифікатах Google і Let's Encrypt немає OCSP URL — лише CRL DP. Для privatbank.ua виконано прямий OCSP-запит (10:51:09 EET = 08:51 UTC):

#out("privatbank.ua_ocsp_query.txt")[
```
WARNING: no nonce in response
Response verify OK
    OCSP Response Status: successful (0x0)
    Produced At: Dec 10 21:37:50 2026 GMT
      Serial Number: 0E8D726E0EF4DDFB09A23DF22EFF00CB
    Cert Status: good
    This Update: Dec 10 21:21:00 2026 GMT
    Next Update: Dec 17 20:21:00 2026 GMT
```]
Відповідь без nonce і видана за ≈ 11 год до запиту (`Produced At`), тобто попередньо згенерована; чинна вона майже тиждень. Серійний номер збігається з полем сертифіката. Оцінку механізму наведено в п. 5 розділу 4.

*Certificate Transparency.* У всіх сертифікатах є вбудовані SCT: 2 у Google і kpi.ua, 3 у privatbank.ua.

*Постквантовий гібрид.* Клієнт в усіх трьох випадках запропонував однакові групи й дві частки `key_share` (X25519MLKEM768 і x25519). Лише Google обрав X25519MLKEM768; privatbank.ua і kpi.ua взяли вже надіслану частку x25519, тому HelloRetryRequest не знадобився. Розміри часток у трейсі збігаються з конструкцією гібрида: від клієнта 1216 байт (ключ інкапсуляції ML-KEM-768, 1184 байти, + X25519, 32 байти), від сервера 1120 байт (шифротекст ML-KEM-768, 1088 байт, + 32 байти X25519) #cs("rfc10024", [§4.1–4.2]).

== Етапи встановлення з'єднання TLS 1.3

Послідовність однакова для всіх трьох ресурсів; нижче значення для www.google.com (`www.google.com_trace_tls13.txt`).

#figure(
  small(table(
    columns: (0.6cm, 1.6cm, 3.3cm, 1fr, 2.7cm),
    align: left + horizon,
    inset: 4pt,
    table.header([*№*], [*Напрям*], [*Повідомлення*], [*Що видно в трейсі*], [*Захист*]),
    [1], [C → S], [ClientHello], [`supported_versions`: TLS 1.3, TLS 1.2; `key_share`: X25519MLKEM768 (1216 байт) і x25519 (32 байти); SNI `www.google.com`; `signature_algorithms`], [відкрито],
    [2], [S → C], [ServerHello], [`TLS_AES_256_GCM_SHA384`, `supported_versions` = TLS 1.3 (772), `key_share` X25519MLKEM768 (1120 байт)], [відкрито],
    [3], [S → C], [ChangeCipherSpec], [фіктивний запис для сумісності з middlebox #cs("rfc9846", [App. E.4])], [відкрито],
    [4], [S → C], [EncryptedExtensions], [Length=2, `No extensions`], [handshake-ключі],
    [5], [S → C], [Certificate], [Length=2482, 3 сертифікати], [handshake-ключі],
    [6], [S → C], [CertificateVerify], [`ecdsa_secp256r1_sha256 (0x0403)`], [handshake-ключі],
    [7], [S → C], [Finished], [`verify_data` 48 байт], [handshake-ключі],
    [8], [C → S], [ChangeCipherSpec], [фіктивний запис], [відкрито],
    [9], [C → S], [Finished], [`verify_data` 48 байт], [handshake-ключі],
    [10], [C → S], [Alert], [`close notify` (дані застосунку не передавались)], [ключі даних],
  )),
  caption: [Повідомлення handshake TLS 1.3 (1-RTT)],
)

#out("www.google.com_trace_tls13.txt", breakable: true)[
```
    ServerHello, Length=1206
      server_version=0x303 (TLS 1.2)
      cipher_suite {0x13, 0x02} TLS_AES_256_GCM_SHA384
        extension_type=key_share(51), length=1124
            NamedGroup: X25519MLKEM768 (4588)
...
  Content Type = ApplicationData (23)
  Length = 2640
  Inner Content Type = Handshake (22)
    EncryptedExtensions, Length=2
...
    CertificateVerify, Length=75
      Signature Algorithm: ecdsa_secp256r1_sha256 (0x0403)
```]

Зовнішній тип запису після ServerHello — `ApplicationData (23)`; `Inner Content Type = Handshake (22)` OpenSSL показує лише тому, що сам розшифровує запис. Сторонній спостерігач бачить тільки ClientHello і ServerHello, а сертифікат сервера — ні. Поле `server_version=0x303` залишене для сумісності, справжня версія узгоджується розширенням `supported_versions` #cs("rfc9846", [§4.3.1]). SNI при цьому передається відкрито (`kpi.ua_trace_tls13.txt`: `.....kpi.ua`). У privatbank.ua `CertificateVerify` має Length=260 (підпис RSA-PSS 256 байт), а `Finished` — 32 байти, бо хеш набору `TLS_AES_128_GCM_SHA256` — SHA-256.

*Відмінність TLS 1.2* (`-tls1_2`): ClientHello → ServerHello → Certificate → ServerKeyExchange → ServerHelloDone → ClientKeyExchange → ChangeCipherSpec → Finished → NewSessionTicket → ChangeCipherSpec → Finished, тобто 2 RTT #c("rfc5246"). `Certificate` і `ServerKeyExchange` передаються з `Content Type = Handshake (22)`, тобто відкрито. Сервер підписує параметри ECDHE в ServerKeyExchange, а не весь транскрипт. Finished має 12 байт. Усі три сервери узгодили `extended_master_secret` #c("rfc7627") (у RFC 9846 перейменоване на `extended_main_secret` #cs("rfc9846", [App. D])).

#out("www.google.com_trace_tls12.txt", breakable: true)[
```
    ServerHello, Length=59
      server_version=0x303 (TLS 1.2)
      Random:
        gmt_unix_time=0x6B1BB93A
        random_bytes (len=28): FA9199689AF00E93…5E444F574E47524401
      cipher_suite {0xCC, 0xA9} TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
...
  Content Type = Handshake (22)
    ServerKeyExchange, Length=112
      KeyExchangeAlgorithm=ECDHE
        named_curve: ecdh_x25519 (29)
        point (len=32): 7028C75882E5572A736E1C7227D2D29755FC9B29...
      Signature Algorithm: ecdsa_secp256r1_sha256 (0x0403)
```]
Останні 8 байт ServerHello.random — `44 4F 57 4E 47 52 44 01` («DOWNGRD» + 01). Це маркер, який TLS 1.3-сервер мусить ставити, коли узгоджує TLS 1.2 #cs("rfc9846", [§4.2.3]). Він присутній у трейсах TLS 1.2 всіх трьох серверів: клієнт, який пропонував TLS 1.3 і отримав такий random, розпізнає відкат версії і розриває з'єднання.

== Автентифікація, узгодження параметрів і ключовий матеріал

*Автентифікація сервера* складається з двох обов'язкових кроків. (1) Клієнт перевіряє ланцюжок з `Certificate` до довіреного кореня: підписи, терміни, Basic Constraints/KU/EKU та відповідність імені з SNI полю SAN (`Verify return code: 0 (ok)`) #c("rfc5280", "rfc9525"). (2) Сервер доводить володіння закритим ключем сертифіката: у TLS 1.3 — підписом *CertificateVerify* над хешем транскрипту, який включає обидві частки `key_share`, тож підпис прив'язує сертифікат саме до цього обміну #cs("rfc9846", [§4.5.2]); у TLS 1.2 — підписом параметрів ECDHE у *ServerKeyExchange*. Без другого кроку сертифікат, що є публічними даними, міг би пред'явити будь-хто.

*Узгодження параметрів*: клієнт перелічує можливості (`supported_versions`, `cipher_suites`, `supported_groups`/`key_share`, `signature_algorithms`), сервер обирає по одному значенню (TLS 1.3; набір шифрів; групу; алгоритм підпису, видимий у CertificateVerify). Цілісність узгодження гарантує Finished — HMAC над усім транскриптом: підміна ClientHello посередником зірве перевірку Finished #cs("rfc9846", [§4.5.3]). Відкат версії додатково виявляє маркер DOWNGRD.

*Формування ключового матеріалу*. У TLS 1.3 спільний секрет береться з `key_share`: для x25519 — результат X25519 (privatbank.ua, kpi.ua), для X25519MLKEM768 (Google) — конкатенація секретів ML-KEM-768 і X25519 #cs("rfc10024", [§4.3]). Далі HKDF з хешем набору (SHA-384 або SHA-256) виводить Handshake Secret, з нього — `client/server_handshake_traffic_secret` (ними зашифровано EncryptedExtensions…Finished), потім Master Secret і `application_traffic_secret_0` для даних. Кожен traffic-секрет прив'язаний до хешу транскрипту #cs("rfc9846", [§7.1]). У TLS 1.2 `pre_master_secret` — результат ECDHE x25519 з ServerKeyExchange/ClientKeyExchange; за EMS `master_secret = PRF(pms, "extended master secret", session_hash)`, з нього виводиться `key_block` з ключами та IV #c("rfc5246", "rfc7627"). Ключі обміну ефемерні, тому всі досліджені з'єднання мають forward secrecy. У TLS 1.2 це справедливо лише за умови регулярної ротації ключа шифрування session ticket: усі три сервери видали `NewSessionTicket`, а квиток містить master secret, зашифрований цим ключем сервера.

= Відповіді на питання щодо сучасних механізмів TLS

*1. Принципові відмінності TLS 1.3 від TLS 1.2.* TLS 1.3 прибрав статичний RSA/DH, CBC, RC4 і стиснення: лишилися тільки AEAD і (EC)DHE, тож forward secrecy обов'язкова #c("rfc9846"). Набір шифрів описує лише AEAD і хеш. Повний handshake займає 1 RTT замість 2, а все після ServerHello, включно із сертифікатом, шифрується (табл. 3). Сервер підписує весь транскрипт, для RSA — лише схемою PSS. Ключі виводяться через HKDF, додано маркер захисту від downgrade і режим 0-RTT, дані якого не мають forward secrecy і можуть бути відтворені повторно #c("rfc9846").

*2. Чому не можна використовувати SSL і TLS 1.0/1.1.* RFC 8996 забороняє TLS 1.0 і 1.1 («MUST NOT be used»), а RFC 9325 — узгодження SSL 2.0/3.0, TLS 1.0/1.1 #c("rfc8996", "rfc9325"). Причини закладені в дизайн: ці версії не підтримують AEAD-шифри, цілісність handshake і автентифікація спираються на SHA-1, а обов'язковими до реалізації є застарілі набори #c("rfc8996"). Конкретні атаки: BEAST (TLS 1.0, передбачуваний IV у CBC) і POODLE (SSL 3.0). CBC-padding-oracle- та RC4-атаки стосуються старих наборів шифрів, які ці версії змушують підтримувати #c("rfc7457"). Це видно на практиці: у TLS 1.0 Google узгодив `ECDHE-ECDSA-AES128-SHA` (CBC + HMAC-SHA1) із підписом `ecdsa_sha1`. Підтримка старих версій також розширює поверхню downgrade-атак, тому privatbank.ua і kpi.ua коректно відповідають alert 70.

*3. Forward Secrecy.* Це властивість, за якої компрометація довгострокового ключа сервера після завершення сесії не дозволяє розшифрувати цю сесію, бо сеансові ключі виведено з ефемерного (EC)DHE і знищено #c("rfc9846"). Без FS (статичний RSA у TLS ≤ 1.2) клієнт шифрує pre-master secret ключем сервера, і викрадений ключ розшифровує всі записані сесії #c("rfc7457"). FS захищає від сценарію «записати зараз — розшифрувати потім», від крадіжки ключа, вимоги його видачі чи витоку на зразок Heartbleed. Від активного MITM у майбутніх сесіях з украденим ключем FS не захищає. У дослідженні всі з'єднання використовували ефемерні X25519 або X25519MLKEM768, хоча клієнт пропонував і `TLS_RSA_WITH_*`, а RSA-сертифікат privatbank.ua має `Key Encipherment`.

*4. Certificate Transparency.* Будь-який довірений CA технічно може випустити сертифікат на будь-який домен. CT робить кожен випуск публічним: CA надсилає (пре)сертифікат у незалежні append-only журнали на основі дерева Меркла й отримує SCT — підписану обіцянку включити запис #c("rfc6962"). Власники доменів і монітори переглядають журнали й виявляють чужі сертифікати на свої імена. CT не запобігає помилковому випуску, а робить його виявлюваним і доказовим. Chrome вимагає CT для всіх публічно довірених сертифікатів: 2 SCT для строку дії ≤ 180 діб і 3 — для довшого #c("chromect"). Наші дані цьому відповідають: 2 SCT у сертифікатах Google (84 доби) і kpi.ua (90 діб), 3 SCT у privatbank.ua (≈ 394 доби).

*5. CRL та OCSP.* CRL — підписаний CA список серійних номерів відкликаних сертифікатів з полями thisUpdate/nextUpdate, адресу якого вказує CRL Distribution Points #c("rfc5280"). OCSP — запит до відповідача CA про конкретний сертифікат з відповіддю `good`/`revoked`/`unknown` #c("rfc6960")\; OCSP stapling дозволяє серверу самому вкласти свіжу відповідь у handshake #c("rfc6066"). Обмеження: затримка актуальності (наша OCSP-відповідь чинна з Dec 10 до Dec 17), розмір CRL, додаткові запити, витік історії відвідувань до CA, а також soft-fail: якщо відповідач недоступний, браузер зазвичай дозволяє з'єднання, тож MITM просто блокує запит. Попередньо обчислені відповіді (як отримана нами) можна відтворювати до їхнього завершення #cs("rfc6960", [§5]). Бюлетень CA/B Forum SC-063 зробив OCSP для CA необов'язковим і вимагає CRL #c("sc063"). Тому GTS і Let's Encrypt вказують лише CRL DP; Let's Encrypt у 2025 р. вимкнув OCSP-відповідачі #c("leocsp"), а Firefox перевіряє відкликання через локальний CRLite #c("crlite"). Amazon OCSP підтримує, тож відсутність stapling у privatbank.ua — це налаштування сервера, а не відмова CA від OCSP.

*6. HSTS.* Заголовок `Strict-Transport-Security: max-age=…; includeSubDomains` наказує браузеру протягом `max-age` звертатися до хоста лише через HTTPS (переписувати `http://` до відправки запиту) і розривати з'єднання за будь-якої помилки TLS без можливості «продовжити попри попередження» #c("rfc6797"). Він захищає від SSL stripping (MITM утримує жертву на HTTP, перехоплюючи редирект), від крадіжки cookie через незахищені запити і від того, що користувач прийме підроблений сертифікат. Перший візит лишається вразливим; це закриває вбудований у браузери preload-список. Заголовок, отриманий через HTTP, ігнорується #cs("rfc6797", [§8.1]), тому HSTS у 301-відповіді kpi.ua (`kpi.ua_http_redirect.txt`) не діє, а через HTTPS його не повертає жоден із трьох ресурсів.

*7. Чому сертифікат треба перевіряти, навіть якщо дані шифруються.* Шифрування захищає дані лише від того, з ким не узгоджено ключ. Якщо клієнт не перевіряє, з ким він узгодив ключ, посередник виконує два окремі handshake (з клієнтом як «сервер», із сервером як «клієнт») і бачить та змінює весь відкритий текст. RFC 9846 прямо вказує, що без перевірки ланцюжка з'єднання не має захисту від активного MITM #cs("rfc9846", [App. C.5]). Перевірка має дві обов'язкові частини: ланцюжок до довіреного кореня (термін, відкликання) і відповідність імені хоста #c("rfc9325", "rfc9525"). Без другої частини підійде цілком валідний сертифікат зловмисника на інший домен.

= Дослідження вразливості Heartbleed (CVE-2014-0160)

*Сутність.* Heartbleed — помилка в реалізації розширення Heartbeat (RFC 6520) у бібліотеці OpenSSL. Розширення працює як keep-alive: одна сторона надсилає `heartbeat_request` з довільним payload і полем `payload_length`, інша повертає той самий payload #c("rfc6520"). OpenSSL брав довжину з поля `payload_length` і не порівнював її з реальною довжиною запису. Зловмисник надсилає 1 байт даних, заявляє довжину до 65535 і отримує у відповідь до 64 КБ сусідньої пам'яті процесу #c("heartbleed", "osadv"). Повторні запити дають нові фрагменти без обмеження загального обсягу. NVD: CWE-125 (Out-of-bounds Read), CVSS 3.1 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`, оцінка 7.5 (High) #c("nvd").

*Умови реалізації.* (1) OpenSSL 1.0.1–1.0.1f або 1.0.2-beta1 #c("osadv") (гілки 1.0.0 і 0.9.8 не вразливі #c("heartbleed")). (2) Підтримка heartbeat, увімкнена за замовчуванням; вимкнути її під час handshake неможливо #c("heartbleed"). (3) Зловмиснику досить мережевого доступу до вузла: автентифікація чи позиція MITM не потрібні (AV:N, PR:N, UI:N) #c("nvd"). (4) Вразливі обидві сторони: зловмисний сервер може читати пам'ять вразливого клієнта. (5) Вразливий не лише HTTPS, а й поштові протоколи, VPN та інші сервіси на OpenSSL #c("heartbleed").

*Яка особливість зробила атаку можливою.* Це помилка реалізації, а не протоколу: RFC 6520 вимагає мовчки відкидати повідомлення із завеликим `payload_length` #c("rfc6520"), а OpenSSL цієї перевірки не виконував. У `tls1_process_heartbeat()` (`ssl/t1_lib.c`) і `dtls1_process_heartbeat()` (`ssl/d1_both.c`) довжина зчитувалася з пакета і використовувалася в `memcpy` без перевірки меж; виправлення додало саме перевірку #c("oscommit"):

#block(breakable: false)[
```c
/* OpenSSL 1.0.1f: довжина береться з пакета і не перевіряється */
n2s(p, payload);
memcpy(bp, pl, payload);

/* OpenSSL 1.0.1g: перевірка меж */
if (1 + 2 + payload + 16 > s->s3->rrec.length)
    return 0; /* silently discard per RFC 6520 sec. 4 */
```]
Сприяли помилці мова C без контролю меж і сама конструкція механізму, де відповідь віддзеркалює дані з довжиною, яку задав відправник. RFC 7457 класифікує Heartbleed як атаку на реалізацію через просту помилку перевірки меж #c("rfc7457").

*Наслідки успішної атаки.* Витік довільних фрагментів пам'яті процесу: закритих ключів сертифікатів, паролів, сесійних cookie і токенів, вмісту чужих запитів, а також адрес пам'яті, що допомагають обійти ASLR #c("heartbleed"). З викраденим ключем зловмисник може видавати себе за сервер і, якщо не було forward secrecy, розшифрувати раніше записаний трафік. Атака не залишає слідів у журналах, тому власник мусить вважати всі секрети скомпрометованими #c("heartbleed"). Порушується насамперед конфіденційність (C:H), а через викрадені ключі — і автентичність.

*Усунення і протидія.* (1) Оновлення до OpenSSL 1.0.1g (07.04.2014) або, якщо негайно неможливо, перекомпіляція з `-DOPENSSL_NO_HEARTBEATS` #c("osadv"). (2) Оскільки слідів немає, після оновлення потрібно згенерувати нові ключові пари, перевипустити і відкликати сертифікати, інвалідувати сесії та змінити паролі #c("heartbleed"). (3) Forward secrecy (ECDHE) захищає минулий трафік навіть у разі витоку ключа. (4) Системно OpenSSL прибрав механізм: у 1.1.0 heartbeat для TLS видалено, а в 1.1.1 підтримку heartbeat видалено повністю #c("oschanges"). (5) IDS може виявити атаку за невідповідністю розмірів запиту й відповіді #c("heartbleed").

*Актуальність для TLS 1.3.* Протокольно TLS 1.3 heartbeat не забороняє: у таблиці розширень `heartbeat` дозволено в ClientHello та EncryptedExtensions #cs("rfc9846", [§4.3]). Проте конкретна вразливість CVE-2014-0160 для TLS 1.3 неактуальна: вразливі версії OpenSSL 1.0.1–1.0.1f TLS 1.3 не підтримують, а OpenSSL ≥ 1.1.1, де з'явився TLS 1.3, heartbeat не реалізує взагалі #c("oschanges"). Клас помилок (читання за межами буфера через довіру до довжини з пакета) лишається актуальним для будь-якої версії, бо це помилка коду, а не криптографії. Обов'язкова forward secrecy у TLS 1.3 обмежує наслідки подібних витоків: викрадений ключ уже не розшифровує записаний трафік.

= Аналіз ситуації з вимкненою перевіркою сертифіката

*1. Чому з'єднання стало можливим?* Помилка виникала не в криптографічній частині handshake, а на етапі рішення про довіру: ланцюжок не будувався до кореня, сертифікат прострочено або ім'я не збігається з SAN, і клієнт за правилами мав розірвати з'єднання. Вимкнення перевірки (`verify=False` у requests, `curl -k`) прибирає лише цей крок #c("requests", "curl"). Обмін (EC)DHE, вироблення ключів і AEAD-шифрування працюють як раніше, тому handshake завершується успішно, але клієнт тепер приймає будь-який сертифікат з будь-яким ключем.

*2. Які властивості зберігаються, а які порушуються?* Порушується автентифікація сервера: клієнт не знає, з ким узгодив ключ. Конфіденційність і цілісність формально зберігаються щодо пасивного спостерігача: дані зашифровані AEAD, і сторонній вузол їх не прочитає й непомітно не змінить. Але ці властивості тепер діють між клієнтом і невідомою стороною; якщо це зловмисник, конфіденційність і цілісність щодо справжнього сервера фактично втрачено #c("rfc9846", "rfc9325").

*3. Чи може зловмисник прочитати або модифікувати дані?* Пасивний — ні. Активний зловмисник на шляху — так, повністю: він пред'являє клієнту власний сертифікат, клієнт його приймає й узгоджує ключ із ним, а зловмисник окремо встановлює легітимне з'єднання із сервером і пересилає трафік. Він бачить паролі, токени, API-ключі, може змінювати запити й відповіді, і жодна сторона цього не помітить #cs("rfc9846", [App. C.5]).

*4. За яких умов можлива MITM-атака?* Достатньо можливості перехопити або перенаправити трафік клієнта; сертифікат від довіреного CA не потрібен, бо клієнт нічого не перевіряє. Типові сценарії: спільна мережа (публічний Wi-Fi, підставна точка доступу, ARP-spoofing), підміна DNS, скомпрометований маршрутизатор чи провайдер, проксі в мережі (корпоративна TLS-інспекція, налагоджувальні проксі), шкідливе ПЗ, що змінює налаштування проксі.

*5. Як правильно усунути початкову проблему?* Спершу діагностувати причину (`openssl s_client -connect host:443 -servername host -showcerts`, текст помилки бібліотеки), а не придушувати її. Далі:
- неповний ланцюжок — налаштувати сервер надсилати проміжні сертифікати (fullchain);
- прострочений сертифікат — перевипустити й автоматизувати оновлення (ACME);
- невідповідність імені — випустити сертифікат з потрібним ім'ям у SAN або звертатися за ім'ям із сертифіката; перевірку імені не вимикати #c("rfc9525")\;
- самопідписаний чи внутрішній CA — додати саме цей кореневий сертифікат як довірений (`verify="/path/ca.pem"` у requests, `--cacert` у curl), не вимикаючи перевірку #c("requests", "curl")\;
- неправильний годинник клієнта або застаріле сховище коренів — синхронізувати час, оновити CA-bundle.
Вимкнення перевірки допустиме хіба що в ізольованому тестовому середовищі через окрему конфігурацію, а не в робочому коді.

= Перелік використаних джерел

#context {
  let a = cited.final()
  set par(justify: false, spacing: 0.5em)
  set text(size: 10.5pt)
  enum(numbering: "1.", ..a.map(k => [#refs.at(k)#acc]))
}

= Висновки

Усі три ресурси узгодили TLS 1.3 з AEAD-шифрами та ефемерним обміном ключами, тож з'єднання мають forward secrecy, а ланцюжки успішно перевірено до коренів GTS Root R4, Amazon Root CA 1 та ISRG Root X2 у сховищі macOS. Google єдиний обрав постквантовий гібрид X25519MLKEM768 і водночас досі приймає TLS 1.0/1.1 з CBC-шифром і підписом на SHA-1, тоді як privatbank.ua і kpi.ua такі версії відхиляють. Порівняння трейсів показало практичні відмінності TLS 1.3: сертифікат передається зашифрованим, автентифікація виконується підписом усього транскрипту, а TLS 1.2-відповіді серверів містять маркер захисту від відкату `DOWNGRD`. Кількість SCT (2 у сертифікатах на 84–90 діб і 3 у сертифікаті на ≈ 394 доби) відповідає політиці CT Chrome. Відсутність OCSP URL у Google і Let's Encrypt відображає перехід галузі від OCSP до CRL, а OCSP stapling не надсилає жоден сервер, тож браузер, що перевіряє OCSP, мусив би сам звертатися до відповідача. Жоден ресурс не повертає HSTS через HTTPS, тому без внесення домену до preload-списку браузера (його ми не встановили) кожне звернення через `http://` вразливе до SSL stripping, а для www.google.com, де HTTP-версія віддає 200 OK без редиректу, — і вся сесія. Heartbleed є помилкою реалізації, а не протоколу, і проти такого класу помилок версія TLS не захищає. Вимкнення перевірки сертифіката залишає шифрування, але знищує автентифікацію сервера; правильне рішення — усунути причину помилки, а не перевірку.
