# Architektura CipherVault

CipherVault ukládá binární obsah zašifrovaný klientem jako JWE General JSON. Klient vybere profil a identifikátor záznamu. Server při každém úspěšném zápisu přidělí verzi a čas. Klient s odpovídajícím privátním klíčem může dešifrovat uloženou verzi lokálně.

```mermaid
flowchart TD
  C[Klientská aplikace] -->|Tajemství profilu, JWKS a JWE| API[Klientské API]
  A[Správce v prohlížeči] -->|Cookie relace| ADM[Admin API]
  A -->|Cookie relace, JWKS a JWE| API
  C --- CE[Lokální šifrování a dešifrování]
  A --- AE[WebCrypto v prohlížeči]
  API --> S[Autorizace, validace JWE, verzování]
  ADM --> S
  S --> DB[(SQLite)]
```

## Hranice mezi klientem a serverem

- [app.py](../app.py) poskytuje WSGI API, statické soubory, správu přístupu a SQLite úložiště. SQLite obsahuje profily, veřejné JWK, metadata a původní bajty JWE. Ukládají se SHA-256 hashe náhodných tokenů a scrypt hashe hesel správce.
- [static/app.js](../static/app.js) používá WebCrypto k tvorbě klíčů, šifrování a dešifrování. Generátor v UI vytváří 3072bitový RSA pár. Privátní JWK se exportuje jako nešifrovaný soubor. Import pro dešifrování zůstává v prohlížeči. Dešifrovaný obsah se stáhne jako soubor. Při importu existujícího JWE ho UI před odesláním převede z JSON do své serializace.
- Správce vytváří profily a spravuje jejich veřejné klíče. Klient s tajemstvím profilu získá aktivní veřejné klíče, čte historii a přidává verze. Admin relace má přístup ke všem profilům.
- Při zápisu se kontrola aktuálního tajemství, sady aktivních klíčů a přidělení čísla verze provádí v transakci. Čas je UTC s mikrosekundami a roste v rámci záznamu. Číslo verze se počítá samostatně pro každou dvojici profilu a záznamu. Po smazání může poslední dostupná verze klesnout a historie může mít mezery. Počitadlo uchovává poslední přidělené číslo a čas pro případ dalšího zápisu.
- Server ověřuje formát obálky a identifikátory příjemců. Přiřazení zašifrovaného CEK ke správnému veřejnému klíči ověří až příjemce pokusem o dešifrování. SHA-256 uložených bajtů lze použít ke kontrole přesné kopie, zatímco GCM tag ověřuje integritu při dešifrování.

[Integrační příručka](INTEGRATION.md) pokrývá formát JWE, přístup klienta a chování při chybě. [README](../README.md) popisuje lokální provoz a správu. Soukromá adaptace pro Sites používá samostatný Worker, metadata v D1 a JWE v R2. Databáze z lokálního spuštění a úložiště Site jsou oddělené. Při smazání na Sites se v jedné transakci odstraní metadata verze z API a uloží se požadavek na odstranění JWE z R2. Pokud odstranění z R2 selže, lze ho zopakovat bez obnovy verze do API.

## Model důvěry a provoz

- Klientské šifrování skrývá obsah před serverem, který ukládá data. Aktivně kompromitovaný host může podvrhnout distribuované veřejné klíče nebo JavaScript. Pro citlivý provoz ověřujte veřejné klíče z nezávislého důvěryhodného zdroje a používejte důvěryhodně distribuovaného klienta.
- Server vidí identifikátory, časy, velikosti a seznam příjemců. Každý držitel tajemství profilu má stejná oprávnění. Obsah chrání JWE. Identitu odesílatele by musel doložit samostatný podpis, který API v této verzi neposkytuje. Ochrana před vrácením serverové historie do staršího stavu není implementována.
- Historické verze závisejí na odpovídajících privátních klíčích. Nový příjemce automaticky nezíská přístup ke starým verzím. Deaktivace klíče ovlivňuje nové zápisy. Příjemce s dříve staženou verzí a odpovídajícím klíčem ji může dál dešifrovat.
- Pro vlastní internetový provoz patří před WSGI server TLS. Naplánujte rate limiting, kvóty, ochranu proti DoS, audit, monitoring, revokaci správců, reset hesel, zálohování a ověření obnovy SQLite. Při integraci identity důvěřujte pouze identitě, kterou ověřil hostitel. Testy API a WebCrypto pokrývají interoperabilitu a základní workflow. Bezpečnostní audit a prohlížečové end-to-end ověření mají samostatný rozsah.

## Standardy

- [RFC 7516 – JSON Web Encryption](https://www.rfc-editor.org/rfc/rfc7516)
- [RFC 7517 – JSON Web Key](https://www.rfc-editor.org/rfc/rfc7517)
- [RFC 7518 – JSON Web Algorithms](https://www.rfc-editor.org/rfc/rfc7518)
- [RFC 7638 – JWK Thumbprint](https://www.rfc-editor.org/rfc/rfc7638)
