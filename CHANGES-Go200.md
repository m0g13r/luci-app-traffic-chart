# Go200 – End-to-End-Differential des rpcd-Aufrufs `get_stats`

Bisher wurde das RPC-Backend nur funktionsweise geprueft; die Tests kopierten
das AWK-Programm in den Test und fuetterten handverlesene Eingaben. Go200 fuehrt
das **unveraenderte** `luci.trafficchart call get_stats` unter BusyBox mit dem
Request-Text auf stdin aus und vergleicht Byte fuer Byte mit `runRPCDMethod`.

## Messung der Request-Auslese (jshn)

Auf dem Geraet parst das Skript mit jshn (libubox). jshn aus den libubox-Quellen
gebaut und vermessen: `json_load` scheitert praktisch nie. Fuehrende Nullen werden
normalisiert (`00012` -> `12`), abgeschnittene Objekte liefern nur leere Werte,
nachlaufender Text wird ignoriert, Booleans werden `1`/`0`, `null` wird leer,
Arrays/Objekte werden Platzhaltertext, Doubles werden `%f`, Integer saettigen bei
int64, nur Top-Level-Schluessel zaehlen, bei doppelten Schluesseln gewinnt der
letzte.

## Korrigiert (`rpcd.go`)

1. **History-Tor.** Das Skript betritt den History-Zweig, sobald der Request-Text
   `"history"` *enthaelt* (auch als Wert, bei `history:0`, `"1"`, `true`, bei
   ungueltigem JSON) und ignoriert den Request sonst. Go verlangte
   `History == 1` und lieferte bei ungueltigem JSON `invalid RPC parameters`.
2. **Request-Auslese.** Neu `jshnTopLevel`/`rpcHistoryRequestFromParams` nach der
   gemessenen jshn-Semantik (siehe oben). Typabweichungen wie `"tier":5` fuehrten
   in Go zu einem Fehler, im Original zum Default.
3. **Live-Pfad: Ausgabetexte.** Die vier Fehlerantworten (`aggregator not running`,
   `file empty`, `data unreadable`, `data stale`) sowie `restart` und
   `update_domains` schreibt das Skript mit Leerzeichen nach dem Doppelpunkt
   (`{"error": "..."}`); Go schrieb kompaktes JSON. `update_domains` meldet im
   Original `domain update started` (Go: `queued`). Das Frontend wertet den Text
   nicht aus; die Bytes sind jetzt gleich.
4. **Live-Pfad: kein zusaetzliches `\n`.** Das Original gibt `classes.json` per
   `cat` unveraendert aus. Die Datei endet bereits mit `\n`; Go haengte ein
   weiteres an. Ein Bestandstest hatte genau das festgeschrieben.

## Tests

- Neu: `rpcd_get_stats_e2e_parity_test.go`
  - History: 6 Dateisaetze (typisch, winzig, ohne End-Newline, Leerzeilen, CRLF,
    fehlende Dateien) x 37 Request-Varianten (Parameter-Reihenfolge, Whitespace,
    Leading Zeros, Ueberlaufwerte, Typabweichungen, verschachtelte Schluessel,
    Tor-Randfaelle).
  - Live: 13 `classes.json`-Zustaende (frisch, am Limit, veraltet, Zukunft, leer,
    fehlend, fehlende/fehlerhafte Marker, Marker hinter 4096 Byte, CRLF) x 4
    Request-Formen.
  - Mit `TC_TEST_JSHN_DIR` (Verzeichnis mit `jshn` und `jshn.sh` aus libubox) wird
    wie auf dem Geraet geparst. Ohne laufen nur die Requests, bei denen auch der
    `sed`-Fallback dasselbe liefert.
- Der Grenzfall "frisch" liegt 8 s unter der 10-s-Frischegrenze, nicht exakt
  darauf: Ein `/proc/uptime`-Tick zwischen Go- und Shell-Lauf liess den
  Grenzfall sonst flackern.
- Angepasst (kodierten das alte Verhalten): `TestRPCRequestDomainUpdateReturnsQueuedResult`,
  `TestRPCLiveStatsMatchesShellFirst4096ByteCheckAndPassesThroughFile`.

## Nicht abgedeckt

json-c-Erweiterungen (Kommentare, einfache Anfuehrungszeichen, unquotierte
Schluessel) in Requests; LuCI sendet `JSON.stringify`-Ausgabe. Die Methoden
`restart`, `update_domains`, `reset_history` und `get_domain_status` wurden nicht
End-to-End gegen das Skript verglichen (ubus/procd/flock-Umgebung); von ihnen
wurden nur die Antworttexte `restart`/`update_domains` angeglichen.
Keine vollstaendige 1:1-Paritaet behauptet.
