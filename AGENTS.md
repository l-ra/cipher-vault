# CipherVault

Tento repozitář obsahuje samostatné verzované úložiště JWE. Klientská aplikace komunikuje přes HTTP API a může běžet v jiném repozitáři.

## Když stavíš klientskou aplikaci

1. Začni v [integrační příručce](docs/INTEGRATION.md). Obsahuje konfiguraci, tok zápisu a čtení, práci s klíči a akceptační scénář.
2. Pro generování klienta a typů použij [OpenAPI](docs/openapi.yaml). Specifikace pokrývá klientské API s tajemstvím profilu.
3. Pro ověření chování použij [server](app.py), [integrační test API](test_api.py) a [test WebCrypto](test_crypto.cjs). Šifrování pro webové UI je ve [static/app.js](static/app.js). Architekturu a model důvěry popisuje [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Hranice integrace

- Konfiguruj základní URL API, ID profilu a jeho tajemství. Do první integrace použij lokální API nebo prostředí určené zadáním. Soukromé Sites má vlastní vrstvu přístupu.
- Použij klientské API s tajemstvím profilu. Správu administrátorů, profilů a klíčů prováděj administrátorským rozhraním při přípravě prostředí.
- Šifruj před odesláním. Při šifrování použij JWE General JSON, všechny aktuální aktivní klíče a případné další autorizované příjemce. Privátní klíče a plaintext zpracovávej na straně klienta. Pověření udržuj mimo zdrojový kód, výstupy a logy.
- Přidělenou verzi po zápisu ulož. Po timeoutu ověř stav historie před opakováním téhož POSTu. Při konfliktu se sadou klíčů načti JWKS a znovu zašifruj podle aktualizované sady.

## Lokální ověření

Postup spuštění a závislosti testů popisuje [README](README.md).

```sh
python3 -m unittest -v test_api
node test_crypto.cjs
```

Při změně klientského kontraktu aktualizuj příručku a OpenAPI společně s kódem. Pro ověřování používej dočasnou databázi, testovací tajemství a klíče.
