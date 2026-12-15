# Integrace klientské aplikace

Klient používá CipherVault k uložení a stažení verzí šifrovaných binárních dat. Vlastní datový formát (například JSON dokument nebo soubor) zůstává uvnitř JWE. Typy a klienta HTTP lze odvodit ze [specifikace OpenAPI](openapi.yaml).

## Příprava

1. Spusťte samostatný server podle [README](../README.md#spuštění-na-linuxu) nebo použijte instanci určenou pro aplikaci.
2. V administraci založte profil, například `client-01`. Tajemství profilu uložte do konfigurace aplikace. Při založení i rotaci se zobrazí jednou. Importujte alespoň jeden veřejný RSA JWK nebo vygenerujte dvojici v UI. Privátní klíč uložte u příjemce, který bude data dešifrovat.
3. Pro klienta nastavte základní URL včetně `/api/v1`, identifikátor profilu a jeho tajemství. Tajemství patří do hlavičky `Authorization: Bearer …`. U soukromého nasazení Sites je navíc potřeba autorizace na úrovni Sites. Ve vývoji můžete použít místní Python API s oddělenou testovací databází.
4. U backendové integrace uložte tajemství do úložiště pověření. U browserové integrace počítejte s tím, že prohlížečový JavaScript nemůže tajemství skrýt před uživatelem. Lokální API neposílá CORS hlavičky. Pokud aplikace běží na jiném originu, použijte podle potřeby serverovou trasu na originu aplikace, která autorizuje uživatele a přeposílá JWE, veřejné klíče a metadata.

Profil a záznam mají identifikátory o délce 1–128 znaků ASCII. Začněte písmenem nebo číslicí a dále používejte písmena, číslice, tečku, podtržítko nebo pomlčku. Identifikátor záznamu volí klient. Pro všechny verze jednoho dokumentu použijte stejný identifikátor.

## Zápis a čtení

1. Před šifrováním načtěte `GET /profiles/{p}/keys`. Odpověď je JWKS `{"keys":[...]}` se všemi aktivními veřejnými klíči. Při prázdném seznamu je potřeba dokončit nastavení profilu. Pro citlivý provoz ověřte otisky a jejich změny přes důvěryhodný kanál.
2. Zašifrujte vstupní bajty lokálně pro všechny vrácené klíče a případné další autorizované příjemce. Odešlete celé JWE tělo pomocí `POST /profiles/{p}/records/{id}` s typem `application/jose+json`. Referenční Python server čte tělo podle `Content-Length`, proto nejprve serializujte JWE do bajtů a použijte požadavek s délkou těla. Limit je **16 MiB pro celé serializované JWE**. UI omezuje plaintext na 11 MiB, protože base64url zvětšuje ciphertext.
3. Po `201` uložte přidělené `version` a pro účely kontroly také `sha256`. Odpověď odpovídá tvaru `{record, version, created, size, sha256}`. `size` a `sha256` popisují přesné uložené bajty JWE. Číslování začíná hodnotou 1 pro každou dvojici profil/záznam. Správce může verze smazat. V historii pak mohou být mezery a dřívější URL smazaných verzí vracejí `404`. Čísla se znovu nepoužívají.
4. Stáhněte poslední verzi nebo použijte `/versions/{n}` pro konkrétní verzi. Odpověď je syrové tělo JWE s hlavičkami `X-Record-Version`, `X-Record-Created` a `ETag`. Pro kontrolu hashe počítejte SHA-256 z těla před jeho parsováním. Ověření GCM tagu probíhá při lokálním dešifrování.
5. Pro historický stav použijte `?at=<čas>` na cestě konkrétního záznamu. Pošlete čas s časovým pásmem, nejlépe UTC se sufixem `Z`. Server vrátí nejnovější verzi uloženou v zadaném okamžiku nebo před ním. Metadata používají UTC a mikrosekundy. Kurzor `next_after` z výpisu záznamů je řetězec, z výpisu verzí číslo. Posílejte jej jako `after`, dokud není `null`. Oba výpisy mají výchozí limit 100 a podporují 1–500 položek.

## Formát JWE

- Použijte **JWE General JSON Serialization** i pro jednoho příjemce. Protected header musí obsahovat `enc: A256GCM`. `alg: RSA-OAEP-256` a `kid` musí být po sloučení hlaviček přítomny u každého příjemce. Hlavičky se nesmějí překrývat. Podporováno je volitelné `aad`. `zip` a `crit` server odmítá.
- Použijte jeden nový náhodný 256bitový CEK, jeden 96bitový IV a 128bitový GCM tag. JOSE knihovna zabalí CEK jednotlivě pro každého příjemce. Příjemců může být 1–64 a každý má unikátní `kid`. Binární pole jsou kanonická base64url bez výplně.
- Profilové veřejné klíče jsou RSA 2048–4096 bitů s exponentem 65537. Pro další příjemce použijte stejný rozsah a konvenci `kid`, tedy SHA-256 JWK thumbprint dle RFC 7638 z polí `e`, `kty` a `n`. Vestavěné UI vybírá příjemce podle tohoto otisku.
- Po rotaci veřejných klíčů nechte dostupné privátní klíče potřebné ke čtení historie. Když příjemce nemá odpovídající klíč nebo ověření tagu selže, aplikace nesmí použít výsledek dešifrování.

### Příklad šifrování v Node.js

Nainstalujte `jose` do klientského projektu a uložte následující příklad jako `encrypt.mjs`. Předpokládá `keys.json` s odpovědí JWKS a lokální `payload.bin`. Pro demo vytváří `payload.jwe.json`. V aplikaci před importem validujte důvěryhodnost sady klíčů podle svého modelu přístupu.

```js
import { readFile, writeFile } from 'node:fs/promises';
import { GeneralEncrypt, importJWK } from 'jose';

const { keys } = JSON.parse(await readFile('keys.json', 'utf8'));
if (keys.length === 0 || keys.length > 64) {
  throw new Error('Profil musí mít 1–64 příjemců');
}

const plaintext = await readFile('payload.bin');
const encryption = new GeneralEncrypt(plaintext)
  .setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' });

for (const jwk of keys) {
  const key = await importJWK(jwk, 'RSA-OAEP-256');
  encryption.addRecipient(key).setUnprotectedHeader({ kid: jwk.kid });
}

const body = JSON.stringify(await encryption.encrypt());
if (Buffer.byteLength(body) > 16 * 1024 * 1024) {
  throw new Error('JWE překračuje 16 MiB');
}
await writeFile('payload.jwe.json', body);
```

### Příklad HTTP v Bash

Následující příklad načte klíče, spustí `encrypt.mjs`, zapíše verzi a stáhne ji podle jejího čísla i času.

```sh
BASE=http://127.0.0.1:8080/api/v1
P=client-01
RECORD=document-123
read -rsp 'Tajemství profilu: ' CV_PROFILE_SECRET
printf '\n'

vault() {
  printf 'header = "Authorization: Bearer %s"\n' "$CV_PROFILE_SECRET" |
    curl --config - --fail-with-body --silent --show-error "$@"
}

vault "$BASE/profiles/$P/keys" > keys.json
node encrypt.mjs
vault -H 'Content-Type: application/jose+json' \
  --data-binary @payload.jwe.json "$BASE/profiles/$P/records/$RECORD" > version.json
N=$(python3 -c 'import json; print(json.load(open("version.json"))["version"])')
AT=$(python3 -c 'import json; print(json.load(open("version.json"))["created"])')
vault "$BASE/profiles/$P/records/$RECORD/versions/$N" -o downloaded.jwe.json
vault --get --data-urlencode "at=$AT" \
  "$BASE/profiles/$P/records/$RECORD" -o at-time.jwe.json
unset CV_PROFILE_SECRET
```

## Chyby a opakování

| Situace | Chování klienta |
|---|---|
| `400` | Zkontrolujte identifikátor, parametry, serializaci a JWE hlavičky. |
| `401` | Ověřte profil a jeho tajemství, případně načtěte nové pověření po rotaci. |
| `404` při stažení | Záznam nebo verze k zadanému času nejsou k dispozici. Výpis verzí pro nový identifikátor může vrátit prázdné pole. |
| `409` při zápisu | Načtěte aktuální JWKS. Pokud sada neobsahuje klíč, musí jej doplnit správce. Jinak ověřte novou sadu a znovu zašifrujte z původních dat. |
| `413` | Ověřte délku těla a zmenšete vstup před vytvořením nového JWE podle limitu celého těla. |
| Timeout nebo nejasný výsledek POSTu | Ověřte výpis verzí a pokuste se najít hash přesně odeslaných bajtů. Každý úspěšný POST vytváří novou verzi. Pokud zápis nelze jednoznačně přiřadit, předejte rozhodnutí o opakování aplikaci nebo obsluze. |

Chybové odpovědi lokálního API mají tvar `{"error":"…"}`. Řiďte se status kódem a kontextem operace. Přístupová vrstva hostitele může vracet vlastní tvar chyb.

## Akceptační scénář klienta

- Založte testovací profil se dvěma klíči a uložte dvě různé verze pod stejným ID. Oba příjemci mají umět dešifrovat obě verze. Pokus s chybějícím aktivním příjemcem má vrátit `409`.
- Ověřte poslední verzi, stažení první verze podle čísla i času, shodu hashe uložených bajtů a výpis po stránkách o velikosti 1.
- Ověřte `401` s chybným tajemstvím a po jeho rotaci. Po deaktivaci klíče zašifrujte další verzi s aktualizovanou sadou a zkontrolujte, že dřívější oprávněný příjemce stále dešifruje historii.
- Ověřte odmítnutí JWE s upraveným GCM tagem při dešifrování a zkontrolujte přenos dat. Tělo zápisu obsahuje JWE, tajemství je v autorizační hlavičce a plaintext s privátními klíči zůstávají u klienta. Logy i repozitář mají obsahovat pouze neškodné testovací údaje.

Referenční scénáře jsou v [test_api.py](../test_api.py) a [test_crypto.cjs](../test_crypto.cjs).
