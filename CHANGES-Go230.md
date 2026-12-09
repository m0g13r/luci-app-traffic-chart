# Go230 – Flash-Persistenzziele: `_safe_mkdir_flash()` vollständig beim Start abbilden

## Abweichungen

`trafficchart-agg` ruft `_safe_mkdir_flash /etc/trafficchart-data "$target"`
beim Aufbau von `PERSIST_TARGETS` auf. Die Funktion verwendet normales
`mkdir` und erbt damit die `umask` des procd-Dienstprozesses. Vor dem späteren
`umask 077` im DNS-Updater-Startpfad entstehen bei der üblichen Dienst-`umask`
`022` die Verzeichnisse mit Modus `0755`.

Go verwendete in `ensureDirectoryTreeNoFollow()` bisher explizit `0700` für den
Root und alle Unterverzeichnisse. Damit war die Erstellung sicher gegen
Symlink-Komponenten, wich aber bei den Berechtigungsbits vom Original ab.

Zusätzlich wurde ein Fehler der sicheren Verzeichniserstellung beim ersten
`InitPersistence()`-Attach bislang nur als interner Attach-Fehler gespeichert.
Das Shell-Original schreibt an dieser Stelle direkt:

```text
config: cannot create '<target>' safely (symlink in the path?) - target not created
```

## Korrektur

- Root und Unterverzeichnisse werden jetzt mit dem `mkdir`-Modus `0777`
  angefordert. Das Betriebssystem wendet wie beim Shell-`mkdir` die geerbte
  Prozess-`umask` an. Unter `umask 022` entstehen somit `0755`-Verzeichnisse;
  bei einer restriktiveren `umask` bleibt die entsprechende Einschränkung
  erhalten.
- Die bestehende FD-relative `openat(O_NOFOLLOW)`-/`mkdirat()`-Erstellung bleibt
  erhalten. Die Berechtigungsangleichung schwächt den Symlink-Schutz nicht ab.
- Fehler aus `_safe_mkdir_flash()` werden typisiert bis zum Startup-Attach
  weitergereicht. `InitPersistence()` schreibt dann die originale
  `logger -t trafficchart`-Diagnose exakt einmal pro fehlgeschlagenem Ziel.
- Das Ziel bleibt wie im Shell-Original in der Ziel-Liste. Attach-Status und
  300-Sekunden-Dateisystem-Retry bleiben unverändert; spätere `persist_tick()`-
  Wiederholungen erzeugen nicht erneut die Startup-Konfigurationsmeldung.

## Regressionen

- `TestEnsureDirectoryTreeNoFollowMatchesShippedShellMkdirMode` extrahiert die
  unveränderte `_safe_mkdir_flash()`-Funktion aus `trafficchart-agg`, führt sie
  unter BusyBox-ash mit `umask 022` aus und vergleicht die Modi des Root- und
  Zielverzeichnisses mit der Go-Erstellung.
- `TestInitPersistenceLogsFlashTargetSetupFailureLikeShellOnce` prüft den
  exakten Diagnose-Text, den erhaltenen Ziel-Eintrag, den `err`-Status, die
  300-Sekunden-Wiederholung und das Ausbleiben doppelter Meldungen bei späteren
  Retries.
- `TestEnsureDirectoryTreeNoFollowRejectsSymlinkComponent` und
  `TestEnsureDirectoryTreeNoFollowRejectsEscapingTarget` sichern weiterhin die
  bestehenden Sicherheitsgrenzen.

## Verifikation

Für Go230 gezielt ausgeführt:
- BusyBox-Differentialtest der Verzeichnismodi: bestanden.
- Startup-Diagnose-/Retry-Test: bestanden.
- Symlink- und Pfad-Escape-Regressionen: bestanden.

Die vollständige Projekttestsuite, Race-Gesamtlauf sowie reale
OpenWrt-/NSS-/PPE-Hardwaretests sind weiterhin nicht als bestanden ausgewiesen.
Vollständige funktionale 1:1-Gesamtsystemparität ist damit nicht bewiesen.
