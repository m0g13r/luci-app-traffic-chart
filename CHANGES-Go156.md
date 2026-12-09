# Go156 – Netify-Flow-Socket-Auswahl wie `trafficchart-apps`

Go156 gleicht die Socket-Auswahl des Application-Readers an das unveraenderte
`trafficchart-apps` an. Die Go155-Variante entschied allein anhand der
Sink-Config und ohne `netifyd -V`; diese Abweichung war nicht dokumentiert.

## Angeglichen

- Versionserkennung einmal beim Start: `NETIFY_BIN` (leer = ungesetzt), sonst
  PATH-Suche `netifyd`, sonst `/usr/sbin`, `/usr/bin`, `/sbin`. `netifyd -V`
  wird wie im Original ausgewertet (`^Netify Agent/MAJ.MIN`, erste Zeile,
  fuehrende Nullen entfernt). Werte ausserhalb von int64 wählen nie den Sink
  (BusyBox-`[ -gt ]`/`[ -eq ]` schlagen fehl).
- `select_flow_socket()` vollstaendig: explizite Nicht-Default-Sockets,
  Sink-Discovery (>= 5.2), bekannte aeltere Version (nur `netifyd.sock`),
  unbekannte Version (Sink vor Legacy). `SOCK` wird zwischen Schleifen-
  durchlaeufen weitergereicht, einschliesslich der Override-Wirkung auf einen
  zuvor entdeckten Socket. Einmalige Warnung bei 5.2+ ohne Socket.
- `discover_v5_sink_socket()`: zeilenweise `sed`-Semantik (letzter
  `bind_address` je Zeile, kein JSON-Parsing), `${path_state_volatile}`/
  `${path_state_persistent}`, Existenzpruefung je Kandidat, Fallback auf
  `netify-sink.sock`.
- `validNetifySocket()` ist ein reiner String-Test: `//` oder `/./` im Namen
  ist ungueltig.
- Die Go-eigene Umgebungsvariable `NETIFY_SOCKET` entfaellt (Original: `SOCK`).
- Nach fehlgeschlagenem Connect wird `apps.map` wie durch
  `publish_empty_map` geleert und die Version erhoeht.

## Tests

`appstream_socket_parity_test.go` extrahiert die ausgelieferten Shell-
Funktionen und den Versionsblock und vergleicht sie unter BusyBox `ash` mit Go
(24 Config-Faelle, 16 Socket-Kombinationen x Explizit x 6 Startwerte x 3
Versionsmodi mit zwei Aufrufen, 21 Versionsausgaben, NETIFY_BIN-/PATH-Suche).
Die Go155-Tests, die die Abweichung festschrieben, wurden entfernt.

## Nebenkorrekturen

- `config_test.go` legte `"  /tmp/from-env  "` im Quellbaum an; der Test laeuft
  jetzt in einem temporaeren Arbeitsverzeichnis.
- `go vet` auf 32-Bit-Zielen (mipsle, ARMv7) scheiterte an einem Konstanten-
  ueberlauf in `nss_qos_rtnetlink_linux_test.go`; behoben.

## Offen

- `wall_refresh()`: Original verlangt `epoch >= last_t` (neuester Bucket) und
  liest `wall_off`/Zeitzone nur alle 60 s/15 s. Go prueft nur `>= 1700000000`.
  Beobachtbare Wirkung noch nicht untersucht.
- Externe Aggregator-Referenz-Seeds und echte OpenWrt-/Qualcomm-NSS-Hardware-
  tests. Keine vollstaendige 1:1-Paritaet belegt.
