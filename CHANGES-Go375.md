# Go375 – Paritätskorrekturen und konsistenter Release-Stand

Go375 schließt drei reproduzierte Laufzeitabweichungen zwischen dem nativen Go-Pfad und
den mitgelieferten OpenWrt-/BusyBox-Referenzpfaden und aktualisiert eine veraltete TLS-Testassertion. Das Paket bleibt auf
OpenWrt 24.10 ausgerichtet; `go.mod` bleibt `go 1.22`.

## Korrekturen

- **Reverse DNS:** Die numerische Sortierschlüssel-Auswertung orientiert sich
  jetzt an `awk`/BusyBox `sort -n` und akzeptiert Dezimal- bzw.
  Exponentialschreibweise sowie numerische Präfixe. Das behebt die im
  Differentialtest reproduzierten Reihenfolgeabweichungen.
- **SSH-Erkennung:** Der zusätzliche Paket-Callback beendet die SSH-
  Erkennung auch dann, wenn `max_detection_pkts` erreicht ist. Das
  Ein-Paket-Budget wird dadurch nicht mehr überschritten.
- **Flow-Metadaten:** Nicht vorhandene Kategorie-Metadaten werden im JSON
  weggelassen, statt ein Objekt mit drei Nullwerten zu veröffentlichen.
- **TLS-Fingerprint-Regression:** Der Test für die persistierte TLS-Fingerprint-
  Zeile prüft nun das aktuelle 15-Feld-Format einschließlich ausgehandelter
  TLS-Version, Cipher Suite und ECH-Feld.

Die genannten Regressionen sind jeweils durch gezielte Tests abgedeckt.
Zusätzliche Startpfadtests bestätigen weiterhin, dass Go374s native Capture-
Architektur mit einem einzigen `trafficchartd capture`-Prozess und ohne
Netifyd-Laufzeitpfad startet.

## Test- und Buildstatus

- Die gezielten Regressionstests für Reverse DNS, Aggregator-/AWK-Ausgabe,
  SSH-Paketbudget, TLS-Fingerprint-Zeile und Domain-Updater bestehen.
- Die BusyBox-NUL-Grep-Paritätsprüfung wird nur ausgeführt, wenn die lokale
  BusyBox 1.36.1 meldet. Das OpenWrt-24.10-Zielverhalten ist auf diese
  Version bezogen; der verwendete Container enthält BusyBox 1.37.0, dessen
  NUL-Grep-Verhalten abweicht. Die übrigen Fetch-Note-Vergleiche laufen auch
  hier und bestehen.
- `go build` und `go vet` wurden mit einem temporären Compile-Stub für
  `github.com/corazawaf/libinjection-go` ausgeführt. Der Stub lag außerhalb
  des Archivs und implementiert keine SQLi-Erkennung. SQLi-Parität ist damit
  nicht bestätigt. Der echte Moduldownload war wegen des nicht erreichbaren
  Go-Modulproxys nicht verfügbar.
- Die OpenWrt-Paket- und Abhängigkeitsprüfungen bestehen. Das
  SDK-Orchestrierungs-Fixture für 24.10.6 erzeugt seine Test-IPKs, ist aber
  kein echter SDK-/IPK-Build. Der optionale Mehrarchitektur-Paket-Build lief
  im Test-Container in den Timeout beim zweiten Cross-Compile; er wird nicht
  als bestanden gewertet.
- Die vollständige unselektierte Testsuite wurde nach diesen Änderungen
  nicht erfolgreich abgeschlossen. Privilegiertes Live-Capture, Installation
  auf einem Router sowie NSS-/Kernel-Hardwareverhalten sind nicht geprüft.

Go375 vervollständigt diese reproduzierbaren Fehlerkorrekturen und die
Versionssynchronisierung. Es ändert nicht die dokumentierte Grenze, dass der
DPI-Code eine eigenständige Go-Implementierung mit portierten bzw.
nDPI-inspirierten Regeln ist und weder `libndpi` einbettet noch vollständige
nDPI-/Netify-Agent-Parität beansprucht. Details: `PARITY-MATRIX-Go375.md`.
