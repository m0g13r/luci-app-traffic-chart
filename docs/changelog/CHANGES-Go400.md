# Go400 – SCTP Deferred-Reset-Barriere nach RFC 6525

## Ergänzt

- Outgoing-SSN-Reset-Anforderungen (RE-CONFIG Parameter 13) werden bis zum
  kumulativen TSN-ACK ihres `Sender's Last Assigned TSN` als deferred geführt.
- Eine positive RE-CONFIG-Antwort (Result 0/1), die vor Erreichen dieser
  ACK-Grenze beobachtet wird, schließt den Reset nicht mehr vorzeitig ab. Die
  finale Erfolgsantwort wird am Request gespeichert und erst angewandt, wenn
  zusätzlich ein SACK den TSN-Wasserstand über die Grenze bewegt.
- Trifft zuerst ein SACK ein, wird die ACK-Grenze markiert; der Request bleibt
  bis zur finalen positiven RE-CONFIG-Antwort offen. Result 6 (`In progress`)
  bleibt nicht-final und löst keine Reassembly-Bereinigung aus.
- DATA- und I-DATA-Chunks mit TSN nach der `Last Assigned TSN`-Grenze werden
  während eines offenen Type-13-Resets für die betroffenen Streams aus der DPI-
  Erkennung herausgehalten. Nicht betroffene Streams und TSNs bis einschließlich
  der Grenze bleiben analysierbar.
- Nach positiver Antwort und bestätigter TSN-Grenze wird die bestehende
  richtungs-/stream-spezifische DATA-/I-DATA-Reassembly-Bereinigung ausgeführt
  und der Request entfernt. TSN-Vergleiche nutzen die vorhandene 32-Bit-
  Seriennummernarithmetik.
- Regressionstestfälle in
  `go/internal/traffic/native_dpi_go400_sctp_deferred_reset_test.go` decken
  Antwort-vor-ACK, ACK-vor-Antwort, `In progress`, selektive Streams und das
  Zurückhalten von DATA jenseits der Barriere ab. Sie wurden nicht ausgeführt.
- `VERSION`, OpenWrt-`PKG_VERSION`, Paket-Verifikationsscript sowie aktuelle
  Dokumentationsverweise sind auf Go400 synchronisiert.

## Bewusste Grenze des passiven DPI-Modells

- Ein SCTP-Endpunkt muss DATA nach der Reset-Grenze tatsächlich lokal puffern
  und nach dem Reset wieder freigeben. Ein passiver Capture-DPI kann diese
  Pakete nicht an SCTP zurückliefern. Go400 unterdrückt daher nur ihre
  Klassifikation, bis die Reset-Barriere vollständig beobachtet wurde; es
  puffert/replayt keine Paket- oder ULP-Daten.
- Die Implementierung erzeugt keine RE-CONFIG-Antworten, startet keine
  Protokolltimer und modelliert keine Retransmission-/Request-Sequence-Engine.
- Association-weites TSN-Reset-Parameter 15, simultane/überlappende Reset-
  Requests und die vollständige SCTP-TCB-Semantik bleiben eigene offene Themen.
- Keine vollständige nDPI-/Netify-Agent-1:1-Parität.

## Nicht ausgeführt

Keine Go-Tests oder Builds, kein `go vet`, keine `-race`-Ausführung, kein
OpenWrt-SDK-/IPK-Build, kein privilegierter Live-Capture und keine
Routerinstallation/-tests. Ausgeführt wurden nur Quellbearbeitung, `gofmt`,
Versions-/Dokumentationsabgleich sowie ZIP- und SHA-256-Prüfung.

Referenz: RFC 6525 Abschnitt 5.2.2 (Receiver-Side Procedures for the Outgoing
SSN Reset Request), insbesondere E2–E6 und Abschnitt 5.2.7.
