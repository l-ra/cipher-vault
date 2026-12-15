# CipherVault – zadání a architektura

Datum původního zadání: 15. prosince 2026.

## Cíl

Samostatné verzované úložiště end-to-end šifrovaných dat pro strojovou komunikaci mezi klienty a administrátory. Server uchovává JWE a metadata, ne plaintext ani privátní klíče. Klient určuje identifikátor záznamu; server eviduje každou verzi. Původním cílem bylo hostování v ChatGPT Sites s přihlášením účtem ChatGPT; referenční MVP je samostatná aplikace s lokální autentizací.

## Funkční požadavky

- Veřejně dosažitelné klientské REST API, chráněné sdíleným tajemstvím profilu; samostatné autentizované administrační webové UI a API.
- Po instalaci inicializace prvního administrátora, který může přidat další administrátory. V MVP je bootstrap chráněn jednorázovým inicializačním tokenem, nikoli libovolným prvním přihlášením.
- Administrátor vytváří komunikační profily s identifikátorem, spravuje veřejné klíče, získá náhodné tajemství profilu a může ho rotovat.
- Administrátor předá identifikátor a tajemství klientovi; klient získá aktuální veřejné klíče jako JWKS.
- Klient šifruje data do JWE General JSON Serialization (RFC 7516), minimálně pro všechny aktivní klíče profilu, případně i pro další příjemce.
- Původní zadání jednou zmiňovalo JWS; zvolen je JWE, protože jde o šifrování. JWS je podpisový formát a případná kombinace s JWE je samostatný požadavek.
- Upload JWE pod dvojicí profil/identifikátor záznamu. Každý úspěšný upload vytváří novou verzi; všechny jsou uchovány.
- Výpis záznamů a verzí, download poslední nebo konkrétní verze, případně výběr nejnovější verze k zadanému času.
- Záznamy řádově stovky kB až jednotky MB. MVP omezuje celé JWE na 16 MiB, plaintext v UI na 11 MiB.
- Administrátor může nahrát již zašifrovaný soubor nebo šifrovat lokálně, stáhnout JWE a dešifrovat jej v prohlížeči po načtení privátního JWK. Může generovat klíčový pár v prohlížeči, uložit veřejný klíč do profilu a stáhnout privátní klíč; ten nesmí být posílán na server.

## Architektura

```mermaid
flowchart TD
  C[Klientská aplikace] -->|Bearer token, JWKS a JWE| API[Klientské API]
  A[Admin v prohlížeči] -->|Admin session| ADM[Admin API]
  A -->|Admin session, JWE| API
  C --- CE[Lokální šifrování]
  A --- AE[WebCrypto: klíče, šifrování, dešifrování]
  API --> S[Autorizace, validace JWE, verzování]
  ADM --> S
  S --> DB[(SQLite: profily, veřejné klíče, verze JWE, admin sessions)]
```

Backend je Python WSGI bez runtime závislostí mimo standardní knihovnu. Frontend používá HTML, CSS a WebCrypto bez externích JS knihoven. Privátní klíče se generují a používají v prohlížeči; export je nešifrovaný JWK. Databáze ukládá původní bajty JWE, metadata, hashe náhodných tokenů a scrypt hashe administrátorských hesel. Verze jsou přidělovány transakčně a server eviduje UTC časy.

## Kryptografické rozhodnutí

| Parametr | MVP |
|---|---|
| Formát | JWE General JSON |
| Šifrování obsahu | A256GCM |
| Distribuce CEK | RSA-OAEP-256 |
| Generované klíče | RSA 3072 bitů |
| Importované klíče | RSA 2048–4096 bitů |
| Identifikace klíče | RFC 7638 SHA-256 JWK thumbprint |
| Tajemství profilu | 256 náhodných bitů |
| Počet příjemců | nejvýše 64 |
| IV / GCM tag | 96 / 128 bitů |

Jeden náhodný CEK je zabalen pro každého příjemce. Server kontroluje strukturu JWE a přítomnost identifikátorů aktivních klíčů, nikoliv skutečnou dešifrovatelnost. Rotace tajemství nebo klíčů nemění již uložené verze. Nový příjemce automaticky nezíská přístup k historii.

## API kontrakt

Detailní kontrakt, autentizace, ukázky curl a instrukce ke spuštění jsou v [README](../README.md).

Klientské API pod /api/v1:
- GET /profiles/{p}/keys
- GET /profiles/{p}/records
- POST /profiles/{p}/records/{id}
- GET /profiles/{p}/records/{id}
- GET /profiles/{p}/records/{id}?at=2026-12-15T10:00:00Z
- GET /profiles/{p}/records/{id}/versions
- GET /profiles/{p}/records/{id}/versions/{n}

GET požadavky pro konkrétní verze vracejí application/jose+json a metadata v HTTP hlavičkách. Časy jsou serverové a dotaz podle času vybere poslední verzi uloženou nejpozději k okamžiku. POST není idempotentní. Tajemství profilu opravňuje k výpisu, čtení i přidávání verzí, ale není dešifrovacím klíčem.

## Ověření a stav

Při importu zdrojů do GitHubu byly lokálně opět spuštěny:
- python3 -m unittest -v test_api — úspěšně, včetně bootstrapu, admin přístupu, profilu, dvou povinných a jednoho dalšího příjemce, 2 MiB dat, historie, časového dotazu, rotace tajemství a deaktivace klíče.
- node test_crypto.cjs — úspěšně, WebCrypto, tři příjemci, 1 MiB, odmítnutí manipulovaného tagu.

Nejde o bezpečnostní audit ani úplné UI testy v reálném prohlížeči. Přihlášení ChatGPT účtem a nasazení Sites nejsou implementovány; aplikace není veřejně nasazena.

## Threat model a práce před produkčním nasazením

E2E ochrana před serverem, který pouze ukládá data, neznamená ochranu před aktivně kompromitovaným serverem: může podvrhnout distribuované veřejné klíče nebo JavaScript. Pro citlivý provoz nezávislé ověřování/pinning klíčů, případně samostatně distribuovaný důvěryhodný klient. Identifikátory, časy, velikosti a seznam příjemců zůstávají viditelné. Sdílené tajemství nerozlišuje jednotlivé odesílatele. JWS/podpis odesílatele, ochrana před rollbackem historie a produkční audit nejsou součástí MVP.

Před internetovým nasazením doplnit TLS a produkční WSGI, rate limiting, kvóty, ochranu proti DoS, audit, monitoring, revokaci admin účtů a reset hesel, zálohování a obnovu, revizi kódu, testy UI a případně objektové úložiště. Ověřit limity hostingu, integraci důvěryhodné identity a mapování rolí. Nevěřit klientem zaslaným neověřeným identitním hlavičkám. Bezpečné ukládání a zálohování privátních klíčů je odpovědnost příjemce.

## Standardy

- [RFC 7516 – JSON Web Encryption](https://www.rfc-editor.org/rfc/rfc7516)
- [RFC 7517 – JSON Web Key](https://www.rfc-editor.org/rfc/rfc7517)
- [RFC 7518 – JSON Web Algorithms](https://www.rfc-editor.org/rfc/rfc7518)
- [RFC 7638 – JWK Thumbprint](https://www.rfc-editor.org/rfc/rfc7638)
- [RFC 7515 – JSON Web Signature](https://www.rfc-editor.org/rfc/rfc7515)
