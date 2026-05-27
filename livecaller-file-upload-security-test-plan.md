# LiveCaller — ფაილების ატვირთვის უსაფრთხოების ტესტირების გეგმა

**მიზანი:** LiveCaller-ის ყველა არხის (email, viber, website, telegram, whatsapp, instagram, messenger) ფაილების ატვირთვის სისტემის სრული უსაფრთხოების შემოწმება — როგორც user-ის, ასევე visitor-ის როლისთვის.

**ფარგლები:** MIME ტიპის ვალიდაცია, ფაილის ზომა, ფაილების რაოდენობა, შინაარსის ანალიზი (NSFW, malware), მესიჯების ლიმიტები, rate limiting და სოციალური ინჟინერიის ვექტორები.

**მეთოდოლოგია:** თითოეული ვექტორი არის დამოუკიდებელი ტესტ-ქეისი (task) რომელიც უნდა შესრულდეს ცალკე — წარმატება ნიშნავს, რომ სისტემა სწორად უარყოფს ან ამუშავებს მავნე ფაილს ისე, რომ არ მოხდეს RCE, XSS, SSRF, DoS, ან მონაცემთა გაჟონვა.

---

## 0. სატესტო გარემოს მომზადება

### Task 0.1 — სატესტო ანგარიშებისა და არხების მომზადება
- გამოყავი ცალკე staging გარემო (არასოდეს გაუშვა production-ზე).
- შექმენი სატესტო ანგარიში თითოეული არხისთვის: email (SMTP/IMAP sandbox), Viber Business, Website widget, Telegram Bot, WhatsApp Business (sandbox), Instagram, Messenger.
- მოამზადე როგორც **user-ის** ასევე **visitor-ის** პერსპექტივა — ლიმიტები განსხვავდება.
- ჩართე ვერბოზული ლოგირება nginx-ზე, Laravel-ში, Node.js worker-ებზე და MySQL slow query log-ზე.
- მოამზადე SIEM/log aggregation (Loki, ELK, ან მინიმუმ centralized log).

### Task 0.2 — ტესტ-ფაილების არსენალის შექმნა
შექმენი ცალკე დირექტორია `~/livecaller-pentest/payloads/` და მოამზადე:
- სუფთა ფაილები თითო MIME ტიპზე (baseline).
- "Polyglot" ფაილები (იხ. Task 3.3).
- EICAR ანტივირუსული ტესტ-ფაილი.
- დიდი ფაილები (ლიმიტზე ცოტა მეტი და ბევრად მეტი).
- Zip bomb-ები (იხ. Task 5.1).
- Malformed/corrupted binary headers (იხ. Task 2.x).

---

## 1. MIME ტიპის და გაფართოების ვალიდაცია

### Task 1.1 — დაშვებული MIME ტიპები (positive baseline)
თითოეული არხისთვის, თითოეული დაშვებული MIME ტიპით ატვირთე სუფთა ფაილი და დაადასტურე, რომ:
- ფაილი წარმატებით აიტვირთა.
- შენახულია სწორი metadata-თი (filename, mime, size).
- გადმოწერისას ბრუნდება იგივე bytes (md5 hash უნდა ემთხვეოდეს).

### Task 1.2 — აკრძალული MIME ტიპები
ცადე ატვირთო **არადაშვებული** MIME ტიპები თითო არხზე:
- `application/x-msdownload` (.exe)
- `application/x-sh` (.sh)
- `application/x-php`, `application/x-httpd-php` (.php)
- `application/javascript`, `text/html` (იქ სადაც არ არის დაშვებული)
- `application/x-msi`, `application/x-bat`
- `application/java-archive` (.jar)
- `application/x-dosexec`

**მოლოდინი:** ყველა უარყოფილია 4xx სტატუსით, ფაილი არ შენახულა.

### Task 1.3 — გაფართოების და MIME-ის შეუსაბამობა (extension spoofing)
- ატვირთე `malware.exe` Content-Type-ით `image/jpeg`.
- ატვირთე `shell.php` Content-Type-ით `application/pdf`.
- ატვირთე `script.js` სახელით `photo.png`.

**მოლოდინი:** სერვერი უნდა ცნობდეს რეალურ MIME-ს ფაილის magic bytes-ით (`finfo`/`mime_content_type`), არა client-ის headers-ით ან გაფართოებით.

### Task 1.4 — Magic bytes-ის გაყალბება
- შექმენი `.php` ფაილი რომელიც იწყება `\x89PNG\r\n\x1a\n` header-ით.
- შექმენი `.exe` რომელიც იწყება `%PDF-1.4` header-ით.
- გადაამოწმე, რომ სერვერი იყენებს **მინიმუმ ორ შემოწმებას**: magic bytes + ფაილის სტრუქტურის რეალური ვალიდაცია (მაგ. PNG-სთვის IHDR chunk).

### Task 1.5 — ცარიელი და null MIME
- `Content-Type: ` (empty)
- `Content-Type: application/octet-stream` (generic fallback)
- `Content-Type` header საერთოდ მოშორებული.

**მოლოდინი:** უარყოფა ან რეალურ MIME-ზე ფოლბექი — არასოდეს უპირობო მიღება.

### Task 1.6 — დიდი ასოები, სპეციალური სიმბოლოები MIME-ში
- `IMAGE/JPEG`, `image/JPEG`, `image/jpeg;`, `image/jpeg ` (trailing space)
- `image/jpeg\r\nX-Injected: header` (CRLF injection)

---

## 2. ფაილის სახელის (filename) მანიპულაცია

### Task 2.1 — Path traversal სახელში
- `../../../../etc/passwd`
- `..\\..\\..\\windows\\system32\\config\\sam`
- `....//....//etc/shadow`
- URL-encoded: `%2e%2e%2f%2e%2e%2fetc%2fpasswd`
- Double-encoded: `%252e%252e%252f`

**მოლოდინი:** ფაილი ინახება მხოლოდ `basename()`-ის შემდეგ, არ ხდება გასვლა allowed storage directory-დან.

### Task 2.2 — Null byte injection
- `shell.php\x00.jpg`
- `image.jpg%00.php`

**მოლოდინი:** PHP 5.3.4+ უკვე იცავს, მაგრამ Laravel-ის Storage-ში და custom validator-ებში გადაამოწმე.

### Task 2.3 — გრძელი filename
- 256 სიმბოლო
- 1024 სიმბოლო
- 65535 სიმბოლო

**მოლოდინი:** ან truncation hash-ის სასარგებლოდ, ან 4xx უარყოფა — არასოდეს MySQL VARCHAR overflow ან filesystem error რომელიც გადმოშლის რეალურ ბილიკს.

### Task 2.4 — Unicode/RTL ტრიკები
- RTL override: `photo\u202Egnp.exe` ვიზუალურად ჩანს როგორც `photoexe.png`.
- Homoglyph: `photo.jpg` სადაც `o` არის Cyrillic `о` (U+043E).
- Zero-width characters: `shell\u200B.php`.

**მოლოდინი:** filename ნორმალიზებულია NFC-ში, RTL override-ები აღმოჩენილია ან ფაილს ენიჭება server-generated UUID სახელი.

### Task 2.5 — Reserved/special სახელები
- Windows: `CON`, `PRN`, `AUX`, `NUL`, `COM1`, `LPT1`
- Unix: სახელი მხოლოდ წერტილებით: `...`, `.`, `..`
- Hidden: `.htaccess`, `.env`, `web.config`

**მოლოდინი:** ფაილს ენიჭება ახალი (UUID/snowflake) სახელი server-ის მხარეს, original filename ინახება მხოლოდ metadata-ში.

### Task 2.6 — Filename-ში HTML/JS injection (stored XSS)
- `<script>alert(1)</script>.jpg`
- `"><img src=x onerror=alert(1)>.png`
- `'); DROP TABLE files;--.pdf` (SQL injection ცადე ცალკეც)

**მოლოდინი:** filename escape-დება ყველგან სადაც ნაჩვენებია — chat UI, admin dashboard, email notifications, push notifications. შეამოწმე Vue.js template-ებში `v-html`-ის გამოყენება.

---

## 3. შინაარსზე დაფუძნებული თავდასხმები

### Task 3.1 — Malicious images
- **Pixel Flood / Decompression bomb:** 100,000 x 100,000 PNG რომელიც ფიზიკურად პატარაა (~few KB) მაგრამ memory-ში გადაცემისას ჭამს გიგაბაიტებს.
- **ImageMagick CVE-ები:** ImageTragick-style SVG with embedded MSL/MVG (თუ თქვენ იყენებთ ImageMagick thumbnail-ისთვის).
- **EXIF payload:** JPEG სადაც EXIF Comment ველში არის PHP code (ეფექტური თუ ფაილი include-დება).
- **Polyglot GIF/PHP:** `GIF89a;<?php system($_GET['c']);?>`

### Task 3.2 — SVG-ით XSS (თუ image/svg+xml რომელიმე არხზე იქნება დაშვებული)
- SVG `<script>` ტეგით.
- SVG `<foreignObject>`-ით.
- SVG `<use href="data:..."`-ით.

**მონიშვნა:** შენი ამჟამინდელი config-ში SVG არ ჩანს დაშვებულ ტიპებში — გადაამოწმე, რომ ეს მართლა ასეა და user ვერ ჩასვამს SVG-ს `<img>` თეგით website widget-ში.

### Task 3.3 — Polyglot ფაილები
- **PDF + ZIP:** PDF რომელიც ასევე ვალიდური ZIP-ია (Trail of Bits-ის PoC-ები).
- **PNG + ZIP:** დამატებული ZIP central directory PNG-ის ბოლოს.
- **JPEG + JavaScript:** ფაილი რომელიც executable-ია ბრაუზერში `<script src>`-ით.
- **PDF + HTML:** PDF რომელიც ბრაუზერში იღება როგორც HTML.

**მოლოდინი:** server-ი ხელახლა ენკოდირებს (re-encode) ან sanitize-ს უკეთებს ფაილს, განსაკუთრებით thumbnail-ის გენერაციისას.

### Task 3.4 — Malware signatures
- **EICAR test string** — სტანდარტული ანტივირუსული ტესტი. ატვირთე .txt, .com, .zip ფორმატებში.
- გადაამოწმე, რომ თქვენი malware scanner (ClamAV/VirusTotal/გარე სერვისი) ჩართულია **ყველა** ფაილისთვის, არა მხოლოდ executable-ებისთვის.

### Task 3.5 — NSFW და violent content
შენ უკვე გაქვს Falconsai-ზე დაფუძნებული NSFW detection microservice. გადაამოწმე:
- ცადე საზღვრული შემთხვევები (artistic nudity, medical imagery).
- გადაამოწმე, რომ ფაილი **მანამდე** იწერება temporary storage-ში სანამ scan დასრულდება — და თუ NSFW-ია, წაიშლება და visitor-ი ვერ ნახავს URL-ით.
- ცადე race condition: ატვირთვა → მყისიერი fetch URL-ით სანამ scan დასრულდება.

### Task 3.6 — Office დოკუმენტებში macros
- `.docx`, `.xlsx`-ში VBA macros (auto-exec).
- DDE attacks (`=cmd|'/c calc'!A1`).
- External references (`oleObject`).

**მოლოდინი:** ფაილი არ ხსნება server-ზე ავტომატურად; თუ preview გენერირდება, ხდება safe converter-ით (LibreOffice headless `--norestore --safe-mode`).

### Task 3.7 — PDF JavaScript და embedded payloads
- PDF JavaScript actions (`/OpenAction`, `/AA`).
- PDF embedded files (`/EmbeddedFile`).
- PDF launching external URLs.
- PDF form-field overflow.

---

## 4. ფაილის ზომის ლიმიტები

ცხრილი თქვენი config-დან (KB):

| არხი | user | visitor |
|------|------|---------|
| email | 25600 | 25600 |
| viber | 200 | 200 |
| website | 20480 | 5120 |
| telegram | 51200 | 51200 |
| whatsapp | 16384 | 100 (!) |
| instagram | 8192 | 8192 |
| messenger | 25600 | 25600 |

### Task 4.1 — ლიმიტზე ცოტა მეტი
თითო არხზე ატვირთე ფაილი:
- ლიმიტი + 1 byte
- ლიმიტი + 1 KB
- ლიმიტი + 1 MB

**მოლოდინი:** 413 Payload Too Large, **მანამდე სანამ ფაილი სრულად მიიღება** (nginx `client_max_body_size`).

### Task 4.2 — Chunked / streaming bypass
- `Transfer-Encoding: chunked` დიდი body-ით.
- `Content-Length` ცრუ მნიშვნელობით (პატარა header, დიდი body).
- Multipart რომელშიც filename ნორმალურია, მაგრამ body გრძელდება MB-ობით.

### Task 4.3 — WhatsApp visitor-ის 100KB ლიმიტი
ეს ძალიან მკაცრი ლიმიტია. ცადე:
- 100KB ფაილი (უნდა გაიაროს).
- 101KB ფაილი (უნდა უარყოს).
- 99KB ფაილი 10 ერთდროულად (იხ. Task 6).

### Task 4.4 — ნულოვანი ზომის ფაილი
- 0-byte upload.
- 1-byte upload.

**მოლოდინი:** ან მიიღება როგორც ვალიდური, ან უარყოფა — არასოდეს crash ან undefined behavior thumbnail-ის გენერაციისას.

### Task 4.5 — ფაილების რაოდენობა per request
თქვენი config-ში: email user=10, telegram visitor=5, website visitor=3, whatsapp visitor=10, viber=1, ა.შ.

ცადე:
- `files_per_request + 1`
- `files_per_request × 10`
- ერთი multipart request-ში 1000 ფაილი (DoS).

---

## 5. Archive და კონტეინერული თავდასხმები

### Task 5.1 — ZIP bombs
- **42.zip** (classic) — 42 KB → 4.5 PB ექსპანდირებული.
- Nested zip (zip შიგნით zip შიგნით ...).
- Quine zip (ციკლური).

**მოლოდინი:** თუ თქვენი სისტემა archive-ებს ხსნის (preview, virus scan), არსებობს `ulimit`, `--max-uncompressed-size`, ან streaming inspection.

### Task 5.2 — ZIP slip
- ZIP შიგნით ფაილი სახელით `../../../etc/passwd`.
- ZIP შიგნით symlink რომელიც მიუთითებს `/etc/shadow`-ზე.

### Task 5.3 — Password-protected archives
- ცადე ატვირთო encrypted ZIP/RAR.
- შეუძლია malware scanner-ს ნახოს შიგნით?

**მოლოდინი:** encrypted archive-ები ან უარყოფილია, ან მონიშნულია "ვერ შემოწმდა" სტატუსით ანტივირუსისგან.

### Task 5.4 — Archive-ის შიგნით executable
- ZIP შიგნით `.exe`, `.sh`, `.php`.
- გადაამოწმე, რომ visitor-ი ვერ ჩამოტვირთავს მათ ვერც URL-ით ვერც preview-ით.

---

## 6. Rate limiting და DoS

### Task 6.1 — Messaging rate limit
თქვენი config-დან მაგალითად:
- email visitor: 5 req/min
- website visitor: 20 req/min
- telegram visitor: 10 req/min

ცადე:
- ლიმიტი + 1 (per minute).
- Burst: 100 request 1 წამში.
- Distributed: 10 IP-დან თითო ლიმიტამდე.

**მოლოდინი:** 429 Too Many Requests, exponential backoff hint header-ში.

### Task 6.2 — Upload rate limit
ფაილის ატვირთვა უნდა ცალკე rate-limited იყოს — არა მხოლოდ მესიჯი. ცადე 100 პატარა ფაილი 1 წუთში visitor-ისგან.

### Task 6.3 — Slow-loris ფაილების ატვირთვაზე
ატვირთვა გახსენი მაგრამ შინაარსი გადასცი 1 byte/sec ტემპით. გადაამოწმე nginx `client_body_timeout` და Laravel-ის timeout-ები.

### Task 6.4 — მესიჯის სიგრძე
- email visitor: 50000 chars
- website visitor: 1000 chars (ძალიან მკაცრი)
- whatsapp visitor: 4096 chars

ცადე ლიმიტი + 1 თითო არხზე. გადაამოწმე truncation vs უარყოფა.

### Task 6.5 — ანგარიშის ლიმიტები
- 5001 tag-ის შექმნა (`account.tags.limit: 5000`).
- 201 user-ის შექმნა (`account.users.limit: 200`).
- 101 widget (`account.widgets.limit: 100`).
- 51 chatbot.
- 5001 shortcut.
- 31 department.

**მოლოდინი:** ლიმიტი enforced server-ზე transaction-ში, არა მხოლოდ UI-ში. გადაამოწმე race condition (ერთდროულად 2 user 4999-დან 5001-მდე გასვლისთვის).

---

## 7. ავთენტიფიკაცია და ავტორიზაცია

### Task 7.1 — Visitor უპირისპირდება user ლიმიტებს
- როგორც visitor (არ-ავტორიზებული), ცადე იპოვო endpoint რომელიც user-ის ლიმიტებს იყენებს.
- შეიცვალე `role` parameter request-ში, ცადე token-ის forging.

### Task 7.2 — Cross-account access
- ანგარიში A-ში ატვირთე ფაილი → მიიღე URL → ცადე წვდომა ანგარიში B-ის სესიით.
- სცადე incremental ID enumeration (თუ ფაილების ID-ები autoincrement-ია).

**მოლოდინი:** ფაილების URL-ები არიან ან unguessable (UUID/snowflake + signature), ან რეალურად შემოწმდება access control თითო request-ზე.

### Task 7.3 — Signed URL-ების ვალიდაცია
- ვადაგასული signature.
- შეცვლილი filename signed URL-ში.
- ერთი ფაილის signature მეორე ფაილზე გადატანა.

### Task 7.4 — Department-based access
თუ ფაილი ეკუთვნის კონკრეტული department-ის conversation-ს, სხვა department-ის agent-მა ვერ უნდა ნახოს.

---

## 8. Storage და სერვერული ვექტორები

### Task 8.1 — დირექტ წვდომა storage-ზე
- ცადე პირდაპირი HTTP GET ფაილზე nginx-ის public path-ით.
- გადაამოწმე, რომ `.htaccess` ან nginx config კრძალავს `.php`, `.phtml`, `.html` ფაილების **შესრულებას** upload directory-ში — მაშინაც კი თუ რომელიმე bypass-ით ფაილი იქ მოხვდა.

### Task 8.2 — SSRF ფაილების მიღებისას
თუ თქვენი chat platform-ი იღებს ფაილებს URL-ით (მაგ. WhatsApp/Telegram media API-დან):
- `http://169.254.169.254/latest/meta-data/` (AWS metadata).
- `http://localhost:6379/` (internal Redis).
- `file:///etc/passwd`.
- DNS rebinding.

**მოლოდინი:** outbound fetch-ი mandatory ცადის ცალკე VPC-ში ან proxy-ით, blocked private CIDR-ებზე.

### Task 8.3 — S3 / AWS misconfig
- S3 bucket public read?
- Signed URL ვადა > 7 დღე?
- ACL public-write?
- Versioning ჩართულია malicious overwrite-ის წინააღმდეგ?

### Task 8.4 — Disk exhaustion
ცადე ატვირთო `files_per_request × 1000` request ერთდროულად მაქს. ზომის ფაილებით. გადაამოწმე monitoring/alerting CloudWatch-ში.

---

## 9. არხ-სპეციფიკური ვექტორები

### Task 9.1 — Email
- **Email spoofing:** SPF/DKIM/DMARC შემოწმება. ცადე `From:` გაყალბება.
- **Attachment-ში HTML email:** `text/html` body-ით cookie stealer.
- **MIME header injection:** `Subject: test\r\nBcc: attacker@evil.com`.
- **OLE attachments** (`.msg`, `.eml` nested).

### Task 9.2 — Viber (200KB ლიმიტი — ძალიან მკაცრი)
- ცადე multi-part upload bypass.
- Viber-ის Bot API-ის webhook-ის spoofing (signature validation).

### Task 9.3 — WhatsApp
- WhatsApp Business API webhook signature (`X-Hub-Signature-256`).
- 24-hour messaging window-ის შემოწმება.
- Template message-ის ფარგლებში media injection.

### Task 9.4 — Telegram
- `getFile` API-ით download — bot token-ის გაჟონვა?
- Inline query payload-ში HTML injection.

### Task 9.5 — Instagram / Messenger (Facebook)
- Webhook verification token.
- Long-lived page access token-ის rotation.
- Embedded signup flow attacks (state parameter).

### Task 9.6 — Website widget
- **Cross-origin upload:** ცადე ატვირთვა სხვა domain-დან — CORS policy.
- **Embedded iframe** — clickjacking protection (X-Frame-Options/CSP frame-ancestors).
- **Visitor cookie/session fixation.**
- **Widget JS injection** — თუ widget-ის კონფიგი dynamic-ია, ცადე `customCss` ან `welcomeMessage`-ში `<script>`.

---

## 10. ლოგირება, აუდიტი და მონიტორინგი

### Task 10.1 — ლოგებში PII / sensitive data
- ფაილების სრული შინაარსი არ უნდა იყოს ლოგებში.
- filename შეიძლება იყოს, მაგრამ ნორმალიზებული.
- შეცდომის stack trace არ უნდა გამოჩნდეს production-ის HTTP response-ში.

### Task 10.2 — აუდიტი
- ყველა upload უნდა იყოს დაფიქსირებული: `user_id`/`visitor_id`, `ip`, `user_agent`, `mime`, `size`, `scan_result`, `timestamp`.
- გადაამოწმე, რომ ლოგები immutable-ია (append-only ან S3 object-lock-ით).

### Task 10.3 — Alerts
შექმენი alert-ები შემდეგი მოვლენებისთვის:
- ერთი IP-დან > N უარყოფილი upload 5 წუთში.
- EICAR/malware ნაპოვნი.
- NSFW detection-მა გაერკვა.
- Disk usage > 80%.
- Failed authentication burst.

---

## 11. Compliance და GDPR/ISO 27001

### Task 11.1 — ფაილების შენახვის ვადა
- Retention policy განსაზღვრულია თითო ფაილის ტიპზე?
- Visitor-ის წაშლის უფლება (Right to Erasure) — ფაილებიც წაიშლება?

### Task 11.2 — Encryption at rest და in transit
- S3 SSE-KMS ჩართული?
- TLS 1.2+ ყველა არხზე (gov clients-ისთვის ხშირად მკაცრი მოთხოვნაა).

### Task 11.3 — Data residency
ბანკი/government clients-ისთვის — ფაილები რჩება საქართველოს იურისდიქციაში? თუ AWS-ის EU region-ში — გადახედე DPA-ს.

---

## 12. Regression და CI/CD ინტეგრაცია

### Task 12.1 — ავტომატური ტესტ-სუიტა
შექმენი PHPUnit/Pest ან Pytest test suite რომელიც covers:
- თითო MIME ტიპის positive და negative case.
- ფაილის ზომის boundary tests.
- Filename sanitization.
- Rate limiting (mock/stub მისაღები).

### Task 12.2 — Fuzzing
- რეგულარული fuzzing AFL++ ან radamsa-ით binary parser-ებზე.
- Burp Intruder ან ffuf upload endpoint-ებზე.

### Task 12.3 — Dependency scanning
- Composer audit (`composer audit`).
- npm audit / `pnpm audit`.
- Trivy/Grype Docker image-ებზე.
- გადაამოწმე ImageMagick, ffmpeg, LibreOffice ვერსიები CVE-ების მიხედვით.

---

## 13. პრიორიტეტიზაცია

**კრიტიკული (გააკეთე უპირველეს ყოვლისა):**
- Task 1.3, 1.4 (MIME spoofing)
- Task 2.1, 2.2 (Path traversal, null byte)
- Task 3.3, 3.4 (Polyglots, EICAR)
- Task 5.1, 5.2 (ZIP bombs/slip)
- Task 7.2, 7.3 (Cross-account, signed URLs)
- Task 8.1, 8.2 (Direct execution, SSRF)

**მაღალი:**
- Task 2.6 (Filename XSS)
- Task 3.1, 3.5 (Image bombs, NSFW)
- Task 4.1, 4.5 (Size, count limits)
- Task 6.1–6.3 (Rate limiting)

**საშუალო:**
- Task 2.4, 2.5 (Unicode, reserved names)
- Task 3.6, 3.7 (Office macros, PDF JS)
- Task 9.x (channel-specific)

**დაბალი (ნუ უარეს, მაგრამ მერე):**
- Task 11.x (compliance — ISO 27001-ის ფარგლებში მაინც დაგჭირდება)
- Task 12.x (automation — ნელ-ნელა)

---

## 14. დასკვნა და მოხსენების ფორმატი

თითო Task-ის შესრულების შემდეგ შეავსე ცხრილი:

| Task | სტატუსი | Severity | Finding | CVE/CWE | Remediation | Fixed in commit |
|------|---------|----------|---------|---------|-------------|-----------------|
| 1.3  | FAIL    | High     | MIME ვალიდაცია მხოლოდ Content-Type-ით | CWE-434 | finfo + magic bytes + actual parse | abc123 |

ფინალური მოხსენება უნდა შეიცავდეს:
- Executive summary (1 გვერდი).
- Findings ცხრილი severity-ით sortirebuli.
- Reproduction steps თითო high/critical-ისთვის.
- Remediation roadmap (sprint-ებად).
- Re-test plan.

---

**მნიშვნელოვანი გაფრთხილებები:**
- არასოდეს გაუშვა ეს ტესტები production-ის ნამდვილ კლიენტებზე — გამოიყენე staging.
- EICAR და malware sample-ები შენახე encrypted volume-ში — წინააღმდეგ შემთხვევაში შენი ანტივირუსი წაშლის.
- WhatsApp/Meta API-ის ფარგლებში არასწორი ტესტირება შეიძლება გამოიწვიოს Business account-ის ჩაკეტვა — გამოიყენე test number/sandbox.
- ბანკის/government კლიენტებთან DPA-ში გადახედე pen-test-ის შეტყობინების ვალდებულებას.
