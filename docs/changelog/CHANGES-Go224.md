# Go224 – Persistenz-Konfiguration wie `_clean()` und fehlende LuCI-Optionen

Go224 portiert zwei Teile des Originals, die im Go-Stand abwichen oder fehlten.
Die Abweichungen wurden durch Quellvergleich (Konfig-Schluessel, UI-Optionen,
Log-Meldungen) gefunden, nicht durch Laufzeittests.

## 1. LuCI-Einstellungsseite (`openwrt/trafficchart_config.js`)

Zwei im Original angebotene Optionen fehlten, obwohl das Go-Backend sie bereits
auswertet; Nutzer konnten sie nur per Hand in `/etc/config/trafficchart` setzen:

- `persist_timeout` ("Access timeout", 3-120 s, Platzhalter 10), an derselben
  Stelle wie im Original (nach dem Schreibintervall).
- `fastpath` ("Skip unchanged connections", Flag, Default 1), nach `row_keep`.
  Der Hilfetext behaelt die Zusage des Originals (identische Ergebnisse,
  abschaltbar) und das Limit von 20000 Eintraegen. Die AWK-spezifischen Zahlen
  ("halbe/drittel CPU-Last", "1 kB je Verbindung") sind fuer Go nicht belegt und
  entfallen; "parsing" wurde zu "decoding".

Danach stimmt die Menge der Optionsnamen (`s.option(...)`) in beiden UI-Dateien
ueberein; die uebrigen Unterschiede sind Textanpassungen an das Go-Backend
(kein `socat`/`tcpdump` mehr).

## 2. Persistenzziele (`history_config.go`)

Das Original bereinigt jede Pfadliste mit `_clean()` und baut Sektionspfade mit
`tc_load_persist_targets()` ein. Abweichungen in Go155-Go223:

| Punkt | Original | Go bisher |
|---|---|---|
| Listentrenner | nur Whitespace; `/mnt/a,/mnt/b` ist ein ungueltiges Wort | zusaetzlich `,` und `;` |
| Tier-Schalter einer `persist_target`-Sektion | aktiv nur bei exakt `1` (fehlend = 1) | alles ausser `0` (leerer Wert war aktiv) |
| Sektionspfad | Rohtext, wird wie die Optionslisten wortweise bereinigt | als Ganzes geprueft; Pfad mit Leerzeichen komplett verworfen |
| Normalisierung | `//`, `/./`, `/.`, Schraegstrich am Ende, Zeichensatz, Punkt-Punkt erst nach dem Zeichensatz | aehnlich, aber andere Reihenfolge der Pruefungen |
| Diagnosen | vier `logger`-Meldungen | keine |

`loadHistoryTargets()` arbeitet jetzt in derselben Reihenfolge: PERSIST_DIR,
5M, 1H, dann die Daily-Liste (nur dort darf `/etc/trafficchart-data` liegen);
Sektionspfade werden vor der Bereinigung an die Tier-Listen angehaengt. Neue
Funktionen: `cleanPersistList`, `normalizePersistWord`, `persistPathAllowed`,
`persistTreeOK`, `persistTargetSectionLists`. Die Meldungen entsprechen dem
Original (mit Praefix `trafficchart: `):

- `config: ignoring invalid persistence path '<wort>'`
- `config: ignoring persistence path '<wort>': must be below /mnt, /media, or /tmp/mnt`
- `config: ignoring duplicate persistence path '<wort>'`

Weiter offen (Stand Go224): `config: cannot create '<pfad>' safely (symlink
in the path?) - target not created`. Das Original legt das Flash-Verzeichnis
beim Start der Konfiguration an; Go legt es beim Anhaengen des Ziels an
(`ensureInternalFlashTarget`). Der fehlende Konfigurationszeitpunkt und die
zugehoerige Diagnose sind noch nicht portiert.

### Cross-Tier-Alias-Merge – in Go229 korrigiert

Das Original fuehrt die bereinigten Listen innerhalb jeder Tier-Liste mit
`_clean()` kanonisch zusammen, der finale `PERSIST_TARGETS`-Schritt dedupliziert
anschliessend aber nur nach exakter Pfadschreibweise (`_seen2`). Zwei
Schreibweisen desselben Verzeichnisses in verschiedenen Tiers ergeben daher
zwei Ziele. Go229 bildet genau diese Reihenfolge nach. Der damalige Go224-Stand
vereinte ueber die kanonische Identitaet und wich damit vom Original ab; siehe
`CHANGES-Go229.md` und `PARITY-MATRIX-Go229.md`.

## Tests

- Neu: `TestCleanPersistListMatchesShippedShellClean`
  (`history_config_clean_parity_test.go`). Fuehrt das echte `_clean()` samt
  `_tree_ok`/`_persist_path_allowed` aus dem Original unter BusyBox aus und
  vergleicht Ergebnisliste und Logzeilen fuer 38 Eingaben (Komma/Semikolon,
  Mehrfach-Schraegstriche, Punkt-Komponenten, `..`, Sonderzeichen, Wurzeln,
  Flash mit und ohne Freigabe). Mutationskontrolle: Trennung an `,` laesst ihn
  anschlagen.
- Vorhandene Tests zu Persistenzzielen und Konfiguration bestehen unveraendert.
- Test-Fix: `domains_update_test.go` (32-Bit): `Atim.Sec`/`Nsec` als `int64`
  an `time.Unix`; `go vet` ist damit wieder auf arm und mipsle sauber.

## Verifikation (dieser Lauf)

Bestanden: `gofmt`; `go vet ./...` auf amd64, arm (GOARM=7), arm64, mipsle;
`make verify-layout`; `node --check` der geaenderten UI-Datei; die Tests zu
Persistenzzielen, `LoadConfig`, `FastPath` und der neue `_clean()`-Vergleich.
Im selben Lauf schlug nur `TestFirstTCConfiguredRateTokenMatchesBusyBoxAWK`
(Fall "CR remains in keyword token") fehl: Go folgt dokumentiert BusyBox 1.37,
die Umgebung hat 1.36.1 (`CR` trennt dort Felder). Das ist kein Befund dieser
Aenderung.

Nicht ausgefuehrt: die vollstaendige Laufzeitsuite, Race-Lauf, reale
OpenWrt-/NSS-/PPE-Hardware.
