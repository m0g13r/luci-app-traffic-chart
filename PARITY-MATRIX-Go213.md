# Historische Paritaetsmatrix Go213 – initiale Persistenz-Timeout-Portierung

Go213 fuehrte die isolierte `trafficchartd persist`-Prozessgrenze und das
Timeout-/Signalverhalten ein. Der initiale Stand war noch nicht vollstaendig
shell-paritaetisch:

| Shell-Verhalten | Initialer Go213-Stand | Korrektur Go214 |
|---|---|---|
| `tc_cfg PERSIST_TIMEOUT 10 int` | Nur `os.Getenv("PERSIST_TIMEOUT")`; globale UCI-Option wurde ignoriert | UCI-Quelle `trafficchart.global.persist_timeout` plus Environment-Vorrang |
| `TOUT`/`TOUT4` | Deadline wurde unabhaengig von Applet-Verfuegbarkeit angewandt | Shell-PATH-Suche; ohne `timeout`-Applet keine Deadline |
| Kein Timeout-Applet | Keine originale Warnmeldung | Logger-Warnung bei konfigurierten Persistenzzielen |
| Signal nach Deadline | Nach 250 ms SIGTERM-Eskalation zu SIGKILL | Nur SIGTERM; ohne `-k` wartet BusyBox weiter |
| Finaler History-Flush | Immer 4s angenommen | 4s nur, wenn `timeout` gefunden wird |

Die korrigierte Paritaet ist in `PARITY-MATRIX-Go214.md` nachgewiesen. Go213 ist
als Zwischenstand dokumentiert, nicht als vollstaendige 1:1-Abnahme.
