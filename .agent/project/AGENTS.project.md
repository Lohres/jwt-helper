# Project Agent Rules

Diese Datei erweitert `AGENTS.md` um projektspezifischen Kontext.

## Projektkontext

- Domain: PHP-Library fuer JWT-Pruefung in Lohres-Projekten.
- Hauptziele:
  - Eingehende JWTs robust validieren (Header, Signatur, Claims).
  - Einfache Einbindung per `Lohres\\JwtHelper\\JwtHelper`.
  - Logging von Validierungsfehlern ueber Monolog.
- Kritische Komponenten:
  - `src/JwtHelper.php` (zentraler Verifikationspfad).
  - Konfiguration (`appName`, `keysPath`) fuer Audience und Key-Datei.
  - Key-Dateien `<keysPath>/<appName>.cache` (JWK JSON).

## Architekturhinweise

- Services/Module:
  - Ein Modul `JwtHelper` mit Methode `checkToken(string $token): array`.
  - Interne Schritte: Token deserialisieren, Header pruefen, Signatur pruefen, Claims pruefen.
- Externe Schnittstellen:
  - Keine Remote-API; Dateisystemzugriff auf JWK-Datei.
  - Bibliotheken: `web-token/jwt-library`, `lcobucci/clock`, `monolog/monolog`.
- Technische Grenzen:
  - Aktuell nur `HS256` erlaubt.
  - Key-Format ist JWK JSON Datei; fehlende/ungueltige Datei fuehrt zu Fehlern.
  - PHP-Anforderung laut `composer.json`: `^8.4`.

## Projektspezifische Regeln

- Namenskonventionen:
  - PSR-4 Namespace `Lohres\\JwtHelper\\`.
  - Oeffentliche API-Aenderungen nur mit bewusstem Versionierungsentscheid.
- Testanforderungen:
  - Mindestens Syntax-Check (`php -l`) fuer geaenderte PHP-Dateien.
  - Bei Logik-Aenderungen an Validierung sollte mindestens ein positiver und ein negativer Token-Fall abgedeckt werden (falls Test-Setup vorhanden).
- Freigabeprozess:
  - Keine Destruktivaktionen ohne explizite Nutzeranweisung.
  - Aenderungen an JWT-Pruefregeln (Algorithmus, Pflichtclaims, Audience-Logik) nur nach expliziter Freigabe.

## Risiken

- Bekannte Risiken:
  - Ueberwaeltigende Fehlermeldungen koennen intern geschluckt werden (false/RuntimeException-Pfade).
  - Harte Bindung auf HS256 kann Integrationen mit asymmetrischen Verfahren ausschliessen.
  - Key-Rotation muss ueber Dateiablage ausserhalb der Library erfolgen.
- Nicht aendern ohne Abstimmung:
  - Public Method `checkToken()` Signatur und Rueckgabetyp.
  - Konfigurationsschluessel `appName` und `keysPath`.
  - Sicherheitskritische Claim-Pruefung (`iat`, `nbf`, `exp`, `aud`) und Header-Algorithmus-Check.
