# Runbook

## Zweck

Dieses Runbook beschreibt den Betrieb und die Basis-Diagnose fuer die JWT-Validierung mit `Lohres\\JwtHelper\\JwtHelper`.

## Voraussetzungen

- Zugriff:
  - Leserechte auf das Projekt und auf das Key-Verzeichnis.
  - Schreibrechte sind fuer reine Laufzeitpruefung nicht erforderlich.
- Umgebungsvariablen:
  - Keine zwingenden Umgebungsvariablen in der Library.
  - Applikation muss Konfiguration mit `appName` und `keysPath` uebergeben.
- Tools:
  - PHP CLI (Version kompatibel zu `composer.json`, aktuell `^8.4`).
  - Composer fuer Abhaengigkeiten.

## Ablauf

1. Abhaengigkeiten installieren: `composer install`.
2. Sicherstellen, dass Key-Datei vorhanden ist: `<keysPath>/<appName>.cache` (JWK JSON).
3. `JwtHelper` initialisieren und `checkToken($token)` aufrufen.
4. Bei Fehlern Logger-Ausgaben pruefen und Key-/Audience-/Zeitclaims verifizieren.

## Verifikation

- Erwartetes Ergebnis:
  - Gueltiger Token liefert Claim-Array.
  - Ungueltiger Token fuehrt zu RuntimeException mit Code `403`.
- Health-Checks:
  - `php -l src/JwtHelper.php` ohne Syntaxfehler.
  - Optional: manueller Smoke-Test mit einem gueltigen und einem ungueltigen Token.

## Rollback

- Rueckgaengig-Schritte:
  - Bei regressiven Aenderungen letzte stabile Revision wiederherstellen.
  - Falls Key-Pfade geaendert wurden, auf vorherige Konfiguration zurueckstellen.
- Sicherheitspruefung danach:
  - Verifizieren, dass weiterhin nur erwartete Algorithmen akzeptiert werden.
  - Verifizieren, dass Audience-Pruefung gegen die korrekte `appName` laeuft.
