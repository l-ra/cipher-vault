# CipherVault – referenční MVP

Samostatná webová aplikace, REST API, SQLite a lokální WebCrypto. Bez externích JS knihoven. Python 3.10+; samotný server nepotřebuje žádné pip balíčky. **Není publikováno v ChatGPT Sites a neobsahuje přihlášení ChatGPT účtem.** Náhradou je lokální přihlášení administrátorů a jednorázový bootstrap token.

## Spuštění na Linuxu

```sh
export CV_BOOTSTRAP_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
printf '%s\n' "$CV_BOOTSTRAP_TOKEN"
python3 app.py
```

Otevřete http://127.0.0.1:8080. První admin zadá token, jméno a heslo (nejméně 14 znaků); další administrátory přidá v UI. Po inicializaci nelze bootstrap opakovat. Databáze je standardně `vault.sqlite3`, proměnná `CV_DB` mění cestu. `CV_PORT` a `CV_HOST` mění adresu lokálního serveru. Soubor databáze a jeho WAL/SHM musí být v soukromém adresáři (např. `umask 077`).

## Kryptografický kontrakt

- JWE General JSON Serialization (RFC 7516), nikoli JWS. `enc=A256GCM` v protected header, `alg=RSA-OAEP-256` společně nebo v per-recipient header. `zip` a `crit` nejsou podporovány. Volitelný `aad` se podporuje.
- RSA veřejné JWK 2048–4096 bitů s exponentem 65537; generátor v UI vytváří 3072bitové klíče. `kid` profilu je RFC 7638 SHA-256 thumbprint (`e`, `kty`, `n`). Pro interoperabilitu s UI použijte stejnou konvenci i pro další příjemce.
- Jeden náhodný 256bitový CEK, jeden 96bitový IV a 128bitový GCM tag; CEK je zabalen pro každého příjemce. Maximálně 64 příjemců. Při uploadu se vyžadují všechny aktuálně aktivní klíče profilu; lze přidat další. Server kontroluje strukturu a `kid`, nikoli schopnost jednotlivých příjemců skutečně rozbalit CEK. To bez privátních klíčů nelze ověřit.
- Soukromý klíč se stáhne jako **nešifrovaný** JWK. Nikdy jej nevkládejte do veřejného importu. Import pro dešifrování používá výhradně WebCrypto v prohlížeči. Dešifrovaný výsledek je binární soubor; neprovádí se vykreslení nedůvěryhodného obsahu.
- Data, která klient odešle, jsou již šifrovaná. Ukládají se původní bajty JWE požadavku. UI může existující JWE přeformátovat před odesláním. SHA-256 je kontrolní součet uložených bajtů, nikoli podpis.

## Klientské API

Základ `/api/v1`. Všechny klientské endpointy jsou dostupné bez admin účtu, avšak vyžadují `Authorization: Bearer <tajemství profilu>`. Žádný anonymní přístup k datům. Tajemství je serverem náhodně generovaný 256bitový token, uložen pouze jako SHA-256. Rotace mění tajemství, nikoli klíče nebo již uložená data.

| Metoda | Cesta | Účel |
|---|---|---|
| GET | `/profiles/{p}/keys` | aktivní veřejné klíče jako JWKS |
| GET | `/profiles/{p}/records?limit=100&after=...` | záznamy, počty verzí, čas |
| POST | `/profiles/{p}/records/{id}` | nový JWE záznam/verze, tělo je JWE JSON |
| GET | `/profiles/{p}/records/{id}` | poslední verze |
| GET | `/profiles/{p}/records/{id}?at=2026-12-15T10:00:00Z` | nejnovější verze nejpozději k zadanému času |
| GET | `/profiles/{p}/records/{id}/versions?limit=100&after=0` | metadata verzí |
| GET | `/profiles/{p}/records/{id}/versions/{n}` | přesná verze |

Příklad:

```sh
BASE=http://127.0.0.1:8080/api/v1
P=client-01
read -rs SECRET
curl -fsS -H "Authorization: Bearer $SECRET" "$BASE/profiles/$P/keys"
curl -fsS -H "Authorization: Bearer $SECRET" -H 'Content-Type: application/jose+json' \
  --data-binary @payload.jwe.json "$BASE/profiles/$P/records/document-123"
curl -fsS -H "Authorization: Bearer $SECRET" \
  "$BASE/profiles/$P/records/document-123/versions/1" -o version1.jwe.json
curl -fsS -H "Authorization: Bearer $SECRET" --get \
  --data-urlencode 'at=2026-12-15T10:00:00Z' "$BASE/profiles/$P/records/document-123"
```

Identifikátory mají 1–128 znaků ASCII (písmena, číslice, tečka, pomlčka, podtržítko; začínají alfanumerickým znakem). Verze začínají 1, pořadí přiřazuje server transakčně. Časy jsou serverové UTC s mikrosekundami. Každý úspěšný POST přidává verzi (opakování požadavku není idempotentní). GET JWE vrací `application/jose+json`, `X-Record-Version`, `X-Record-Created`, `ETag`. Paginace: `next_after` je null na konci. Limit 16 MiB pro celé JSON tělo, což znamená přibližně 11 MiB bezpečného limitu plaintextu při šifrování v UI.

## Admin API

Cookie session po `/auth/login`, 8 h; všechny mutace s admin session vyžadují hlavičku `X-CV-CSRF: 1`. Admin má přístup ke všem profilům a klientským endpointům. Přehled: `GET /admin/admins`, `POST /admin/admins` (`name`, `password`); `GET /admin/profiles`, `POST /admin/profiles` (`id`); `GET/POST /admin/profiles/{p}/keys` (veřejný JWK); `DELETE /admin/profiles/{p}/keys/{kid}` (deaktivace), `POST /admin/profiles/{p}/secret` (rotace). Historická data se nemění. Administrátorské heslo je hashováno pomocí scrypt. Tokeny relací se ukládají jen hashované.

## Testy

```sh
# test API a kryptografické interoperability, vyžaduje cryptography
python3 -m unittest -v test_api
# test funkcí WebCrypto, Node.js 20+
node test_crypto.cjs
```

## Nasazení a bezpečnostní omezení

Toto je vývojová referenční implementace, nikoli auditovaný produkční systém. WSGI `app:application` lze provozovat za produkčním WSGI serverem a HTTPS reverse proxy. Při HTTPS nastavte `CV_SECURE_COOKIE=1`; vývojový server nevystavujte do internetu. Před publikací doplňte rate limiting, kvóty, ochranu proti DoS, administrátorskou revokaci a reset hesel, audit log, zálohování SQLite, monitoring, případně objektové úložiště pro větší objemy, revizi kódu a integraci identity hostitele. Přihlášení ChatGPT není implementováno; pokud Sites poskytuje ověřenou identitu, lokální auth vrstvu je třeba nahradit ověřenou identitou a mapováním rolí. Nevěřte neověřeným HTTP hlavičkám.

Model E2E chrání obsah proti serveru, který pouze ukládá data. Aktivně kompromitovaný server může podvrhnout veřejné klíče nebo JavaScript, který se spouští v prohlížeči. Klienti by měli nezávisle ověřovat/pinovat veřejné klíče a jejich změny; pro silnější model je vhodný nezávisle distribuovaný klient. Identifikátory, časy, velikosti a seznam příjemců nejsou utajeny. Sdílené tajemství není dešifrovací klíč, ale umožňuje čtení i přidávání verzí; neidentifikuje konkrétního odesílatele. JWS či jiný podpis není implementován. Bez soukromého klíče nelze obnovit historické verze; přidání nového příjemce historická data samo nepřešifruje. Testy nejsou bezpečnostní audit ani end-to-end UI test v reálném prohlížeči.
