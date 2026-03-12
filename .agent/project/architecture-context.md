# Architecture Context

## Systemueberblick

- Zweck des Systems:
  - Bereitstellung einer kleinen wiederverwendbaren PHP-Komponente zur JWT-Validierung in internen Projekten.
- Hauptkomponenten:
  - `JwtHelper` als zentrale Klasse.
  - Verifikationskomponenten aus `web-token/jwt-library` (JWS, Header/Claim-Checker, Verifier).
  - Optionales Logging via Monolog.
  - Dateibasierter JWK-Key pro App (`<keysPath>/<appName>.cache`).

## Datenfluss

1. Eingang:
   - Consumer uebergibt JWT-String an `checkToken()`.
2. Verarbeitung:
   - Deserialisierung des compact JWS.
   - Header-Validierung (nur `HS256`).
   - Signaturpruefung mit lokalem JWK.
   - Claim-Validierung (`iat`, `nbf`, `exp`, `aud`) mit FrozenClock.
3. Speicherung/Ausgabe:
   - Bei Erfolg: Claims als assoziatives Array.
   - Bei Fehler: Logging (falls Logger gesetzt) und `RuntimeException("Forbidden", 403)` oder nachgelagerte Fehler aus der Verarbeitung.

## Integrationen

- Externe APIs:
  - Keine.
- Messaging/Queues:
  - Keine.
- Datenbanken:
  - Keine.
  - Persistenzbezug nur auf Key-Datei im Dateisystem.

## Nicht-funktionale Anforderungen

- Sicherheit:
  - Strikte Header/Claim/Sig-Pruefung.
  - Keine Secrets in Logs oder Beispielkonfigurationen hinterlegen.
  - Key-Dateien muessen mit restriktiven Dateirechten betrieben werden.
- Performance:
  - Vollstaendige In-Memory-Pruefung pro Request, keine Netzwerkzugriffe.
  - Performance skaliert vor allem mit Token-Rate und Dateisystemlatenz fuer Key-Lesen.
- Verfuegbarkeit:
  - Abhaengig von lokaler Key-Datei und korrekter Runtime-Konfiguration.

## Entscheidungen und Trade-offs

- Entscheidung:
  - Verwendung von `web-token/jwt-library` mit Claim-/Header-Checkern.
- Alternative:
  - Direkte Nutzung anderer JWT-Libraries oder Eigenimplementierung der Checks.
- Begruendung:
  - Konsolidierte Sicherheitsprimitiven, klare Trennung der Pruefschritte und gute Erweiterbarkeit.
