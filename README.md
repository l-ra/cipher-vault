# CipherVault – referenční MVP

Samostatná webová aplikace s REST API, SQLite a šifrováním přes WebCrypto v prohlížeči. Server běží na Pythonu 3.10+ a používá standardní knihovnu. Prohlížečové rozhraní používá HTML, CSS a JavaScript bez externích knihoven.

Pro vývoj klientské aplikace začněte [integrační příručkou](docs/INTEGRATION.md) a [specifikací OpenAPI](docs/openapi.yaml). Orientaci ve zdrojích pro agenty obsahuje [AGENTS.md](AGENTS.md). Pro návrh nasazení a model důvěry použijte [architekturu](docs/ARCHITECTURE.md).

## Spuštění na Linuxu

```sh
umask 077
export CV_BOOTSTRAP_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
printf '%s\n' "$CV_BOOTSTRAP_TOKEN"
python3 app.py
```

Otevřete http://127.0.0.1:8080. První administrátor zadá inicializační token (nejméně 24 znaků), uživatelské jméno a heslo (14–256 znaků). Po vytvoření prvního účtu se přihlaste. Další administrátory lze přidat v UI. Inicializace se provádí jednou pro každou databázi.

| Proměnná | Výchozí hodnota | Účel |
|---|---|---|
| `CV_BOOTSTRAP_TOKEN` | prázdná | Jednorázová inicializace prvního účtu |
| `CV_DB` | `vault.sqlite3` vedle `app.py` | Cesta k SQLite databázi |
| `CV_HOST` | `127.0.0.1` | Adresa vývojového serveru |
| `CV_PORT` | `8080` | Port vývojového serveru |
| `CV_SECURE_COOKIE` | `0` | Při hodnotě `1` session cookie vyžaduje HTTPS |

Databázi a soubory WAL/SHM udržujte v adresáři s přístupem omezeným na účet serveru.

## Klientské API

Základ je `/api/v1`. Strojový klient posílá `Authorization: Bearer <tajemství profilu>`. Tajemství opravňuje k načtení veřejných klíčů, výpisu a stažení záznamů a k přidávání verzí v daném profilu. Server ukládá SHA-256 tajemství. Rotace zneplatní předchozí tajemství a zachová klíče i historii.

| Metoda | Cesta | Účel |
|---|---|---|
| GET | `/profiles/{p}/keys` | Aktivní veřejné klíče jako JWKS |
| GET | `/profiles/{p}/records` | Výpis záznamů |
| POST | `/profiles/{p}/records/{id}` | Uložení JWE jako nové verze |
| GET | `/profiles/{p}/records/{id}` | Poslední verze nebo stav k okamžiku `?at=…` |
| GET | `/profiles/{p}/records/{id}/versions` | Výpis metadat verzí |
| GET | `/profiles/{p}/records/{id}/versions/{n}` | Původní bajty konkrétní verze JWE |

Úplný kontrakt včetně tvarů odpovědí a statusů obsahuje [OpenAPI](docs/openapi.yaml). [Integrační příručka](docs/INTEGRATION.md) uvádí příklady volání, požadavky na JWE, práci s historií a chování při chybách.

## Admin API

Administrátor má přístup ke všem profilům a klientským endpointům. Úspěšné přihlášení nastaví cookie `cv_session` na 8 hodin (`HttpOnly`, `SameSite=Strict`, volitelně `Secure`). U všech mutací s admin relací a u mutací pod `/auth` a `/admin` pošlete `X-CV-CSRF: 1`. Administrátorská hesla používají scrypt a tokeny relací se ukládají jako SHA-256.

| Metoda | Cesta pod `/api/v1` | Účel |
|---|---|---|
| GET | `/auth/status` | Jméno přihlášeného správce nebo `null` a stav inicializace |
| POST | `/auth/bootstrap` | Založení prvního správce (`token`, `name`, `password`) |
| POST | `/auth/login` | Přihlášení (`name`, `password`) |
| POST | `/auth/logout` | Ukončení relace |
| GET / POST | `/admin/admins` | Výpis nebo přidání správce (`name`, `password`) |
| GET / POST | `/admin/profiles` | Výpis nebo založení profilu (`id`) |
| GET / POST | `/admin/profiles/{p}/keys` | Výpis všech veřejných klíčů včetně příznaku `active` nebo import veřejného RSA JWK |
| DELETE | `/admin/profiles/{p}/keys/{kid}` | Deaktivace klíče pro budoucí zápisy |
| POST | `/admin/profiles/{p}/secret` | Rotace tajemství profilu |
| DELETE | `/admin/profiles/{p}/records/{id}/versions/{n}` | Smazání jedné uložené verze |
| DELETE | `/admin/profiles/{p}/records/{id}` | Smazání záznamu se všemi verzemi |

V administraci lze u záznamu vybrat **Smazat záznam** nebo u konkrétní verze **Smazat verzi**. Obě akce vyžadují potvrzení. API vrací `200` s počtem smazaných verzí v poli `deleted` a pro chybějící záznam či verzi `404`. Smazané verze zmizí z výpisů i historických dotazů. Po novém zápisu číslování pokračuje od poslední vydané verze.

Tajemství je v odpovědi při založení nebo rotaci. Výpis profilů ho neobsahuje. Opětovný import veřejného klíče se stejným `kid` klíč aktivuje.

## Testy

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install cryptography
python -m unittest -v test_api
# test funkcí WebCrypto, Node.js 20+
node test_crypto.cjs
```

## Nasazení

Tento repozitář obsahuje samostatnou implementaci Python WSGI s lokální autentizací a SQLite. Pro vlastní hosting použijte `app:application` za produkčním WSGI serverem a HTTPS reverse proxy. Při HTTPS nastavte `CV_SECURE_COOKIE=1`. Potřebná provozní opatření popisuje [architektura](docs/ARCHITECTURE.md#model-důvěry-a-provoz).

Existuje také samostatná adaptace pro soukromé ChatGPT Sites s Workerem, D1 a R2. Sites vyžaduje přístup na úrovni hostitele ještě před autentizací CipherVault. Pro lokální vývoj a strojovou integraci použijte samostatnou instanci nebo si zajistěte servisní přístup k danému Site. Zdroj adaptace a její data jsou spravovány se Site.
