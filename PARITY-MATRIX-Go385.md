# Paritätsmatrix Go385 – Detection-Status und Give-up-Teilport

| Netify-/nDPI-Funktion | Go385-Port | Grenze |
|---|---|---|
| `detection_guessed` | Netify-Flow-JSON-Feld; gesetzt bei eindeutiger, aktiver Dienstport-Zuordnung nach Erreichen des Payload-Paketlimits | Nur vorhandene `portNames`-Teilmenge; nicht das vollständige `ndpi_detection_giveup()` |
| Give-up-Protokollwahl | prüft Quell- und Zielport, lehnt zwei Kandidaten ab, prüft nDPI-Detektorpolicy und Netify-Protokollregister | keine nDPI-internen heuristischen Detector-, Master-/Subprotocol- oder Flow-State-Prädikate |
| `dpi.map` Persistenz | versioniertes optionales Flagsuffix `__NATIVE_DPI_FLAGS_V1__\t1`; alter Zeilenbestand bleibt lesbar | interner Sidecar-Vertrag, nicht Netify-Originalformat |
| `detection_updated` | stabiler Detection-Fingerprint; einmaliges `true` bei späterer Änderung von App/Protokoll/Risiko/Host/TLS/SSH/GTP-Metadaten | bildet nur sichtbare Go-Event-Felder ab, nicht alle internen Netify-Plugin-Callbacks |
| Flow-Purge | Fingerprint wird mit den First-/Last-Seen-Flowtabellen gelöscht | kurze Capture-/Conntrack-Unterbrechungen bleiben nach bestehender Short-Read-Logik geschützt |
| Abnahme | `gofmt` für geänderte Go-Dateien | Builds, Go-Regressionstests und Routertests absichtlich zurückgestellt |

Vollständige nDPI-/Netify-Agent-Parität bleibt offen. Details: `CHANGES-Go385.md`.
