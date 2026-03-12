# JWT ToDo (Verbesserungsvorschlaege)

## P1 Sicherheit

1. Keine Token im Log ausgeben
- Aktuell wird das komplette JWT in `checkToken()` geloggt.
- Vorschlag: nur Metadaten loggen (z. B. Token-Laenge, Request-ID), nie den Token selbst.

2. Key-Datei robust validieren
- `file_get_contents()` wird ohne Existenz-/Lesbarkeitspruefung genutzt.
- Vorschlag: vor dem Laden `is_file()` und `is_readable()` pruefen, bei Fehlern klare RuntimeException werfen.

3. Claim-Pflichten erweitern
- Geprueft werden `iss`, `sub`, `aud`; Zeitclaims sind Checker-basiert.
- Vorschlag: je nach Sicherheitsprofil `exp`, `iat`, `nbf` explizit als mandatory claims aufnehmen.

## P1 Korrektheit

1. Rueckgabelogik in `checkClaim()` vereinfachen
- Aktuell wird in `checkToken()` mit `is_bool($this->checkClaim(...))` auf Fehler entschieden.
- Vorschlag: `checkClaim()` als `bool` definieren und nur `true/false` zurueckgeben.

2. Fehlerbehandlung beim Key-Parsing absichern
- JWK-Parsing kann fehlschlagen.
- Vorschlag: Parsing-Fehler gezielt catchen und auf einheitliche `Forbidden`-Antwort mappen.

## P2 Wartbarkeit

1. Logger gegen `LoggerInterface` abstrahieren
- Aktuell harte Kopplung auf `Monolog\\Logger`.
- Vorschlag: `Psr\\Log\\LoggerInterface` im Konstruktor verwenden.

2. Konfiguration typisieren
- Aktuell untypisiertes `array $config`.
- Vorschlag: Value-Object oder dedizierte Getter fuer `appName`/`keysPath` einbauen.

3. Wiederverwendbare Konstanten fuer Claims
- Pflichtclaims sind inline hinterlegt.
- Vorschlag: Klassenkonstanten fuer Claim-Namen nutzen, um Tippfehler zu vermeiden.

## P2 Betrieb und Tests

1. Unit-Tests fuer Happy/Fail-Pfade aufbauen
- Mindestens: gueltiger Token, falscher Algorithmus, falsche Audience, abgelaufener Token, fehlende Key-Datei.

2. CI-Checks ergaenzen
- PHP-Lint und Tests in Pipeline aufnehmen.

3. Dokumentation erweitern
- README um Minimalbeispiel fuer Konfiguration und typische Fehlerbilder ergaenzen.
