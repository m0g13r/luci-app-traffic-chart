## Go429 – vollständiger Wegfall des Netifyd-Risk-Subsystems

| Bereich | Ergebnis | Grenze |
|---|---|---|
| Risk-Erzeugung | HTTP-, DNS-, TLS-, SSH-, SMB- und weitere nDPI-Risk-Prüfer sowie Risk-only-Callbacks entfernt | Keine Risk- oder Security-Verdict-Ausgabe mehr |
| Flow-/Event-Daten | Risk-Bitmap, Score, Netify-Risk-ID und zugehörige Flow-/Event-/Soft-Dissector-Felder entfernt | Bestehende externe Verbraucher müssen Risk-Felder als entfallen behandeln |
| Credential-Inspektion | Mail-/Telnet-/IRC-Credential-Sammlung und entsprechende Exportpfade entfernt | App-Erkennung bleibt, Inhalte/Passwörter werden nicht ausgewertet |
| TLS/SSH-Metadaten | SNI, JA3/JA4/JA3S/JA4S, ALPN, SSH-HASSH und Host-Key-Fingerprints bleiben | Keine TLS-/SSH-Schwachstellenbewertung |
| Persistenz | Neue `dpi.map`-Zeilen enthalten keine Risk-Bitmap; Go428-Legacy-Zeilen werden ohne Risk-Wert eingelesen | Alte Risk-Werte werden beim Laden verworfen |
| Abhängigkeiten | LibInjection und alle weiteren externen Go-Module/Cache-/Patch-Dateien entfernt | `go.mod` ist stdlib-only; kein SDK-Download erforderlich |
| Validierung | Build, Vet, Test-Compile und gezielte DPI-/TLS-/SSH-/Netify-Regressionen bestanden | Vollständige Suite überschreitet äußeres Laufzeitlimit; echter SDK/IPK- und Router-Live-Test offen |

Details: `CHANGES-Go429.md`, `ABNAHME-Go429.md` und `INSTALL-Go429-RISK-CLEANUP.md`.

---

## Go428 – Quellcode-Bereinigung

| Bereich | Ergebnis | Grenze |
|---|---|---|
| Unreferenzierte Deklarationen | 45 private Funktionen, Typen und Konstanten aus 21 Go-Dateien entfernt; keine Produktions- oder Testreferenzen im Repository gefunden | Statische Referenzprüfung mit manueller Sichtung; kein formaler Whole-Program-Deadcode-Beweis |
| Doppelte Logik | Doppelte `AccountingAt`-Zuweisung im Poll-Pfad entfernt; ungenutzter Serialisierungswrapper und Importreste bereinigt | Aktiver Ersatzpfad bleibt erhalten |
| Laufzeitverhalten | Keine beabsichtigte Änderung an DPI, Capture, BPF, History-Format, Accounting oder LuCI-Ausgabe | Kein Laufzeit-/CPU-Gewinn behauptet; ARMv7-Binary gleich groß wie Go427 |
| Validierung | Build, Vet, ausgewählte Regressionstests und OpenWrt-Verifierskripte bestanden | Vollständige Go-Suite wegen Ausführungszeitlimit nicht abgeschlossen; kein echter SDK-/IPK- oder Router-Live-Test |

Details: `CHANGES-Go428.md`, `ABNAHME-Go428.md` und `INSTALL-Go428-CODE-CLEANUP.md`.

---

## Go427 – App-Label-Sentinel `0` abweisen

| Bereich | Ergebnis | Grenze |
|---|---|---|
| Netify-Flow-JSON | `detected_application_name: "0"` fällt auf `detected_protocol_name` zurück; ohne gültigen Protokollnamen wird `Unknown` verwendet | Andere unbekannte / nicht katalogisierte App-Namen werden nicht pauschal verworfen |
| Signaturkatalog | `app`-/`dom`-/`net`-Datensätze mit ID 0 sowie App-Tag `0` werden ignoriert | Bezieht sich auf den reservierten Unknown-Sentinel, nicht auf andere numerische IDs |
| Vorhandene App-Map | Alte `apps.map`-Zeilen mit Label `0` werden beim Laden als unbekannt behandelt | Bereits archivierte History-Buckets werden nicht rückwirkend umgeschrieben |
| Validierung | Gezielte AppStream-, Signaturparser- und Alt-Map-Regressionen | Vollständige Go-Suite und Router-Live-Abnahme separat |

Details: `CHANGES-Go427.md`, `ABNAHME-Go427.md` und `INSTALL-Go427-ZERO-APP-LABEL.md`.

---

## Go426 – Jahres-History und Qdisc-Snapshot

| Bereich | Ergebnis | Grenze |
|---|---|---|
| `1d`-Tages-Buckets | Bis zu 64 reguläre Apps und Ziele (jeweils bis zu 8 Warn-Kandidaten zusätzlich), 32 reguläre Geräte plus bis zu 8 Warn-Geräte | Bewusste Go426-Erweiterung gegenüber Shell-Top-K 12/8/12; alte `(other)`-Summen lassen sich nicht rückwirkend aufteilen |
| `5m`/`1h`-Buckets | Bisherige Top-K-Grenzen unverändert | Kein zusätzliches Aufblähen der kürzeren Zeitstufen |
| Jahresaggregation | Mehr Tageskandidaten bleiben für die Summierung über 365 Tage sichtbar | Vollständige Kandidatenparität ist bei Begrenzung auf 64 je Tag nicht garantiert |
| Qdisc-Abfrage | Ein gemeinsamer Netlink-Snapshot pro TC-Messzyklus | Live-Qdisc-Abnahme auf Router noch offen |
| Validierung | Gezielte Tests, Build, Vet, OpenWrt-Verifier und statischer ARMv7-Build bestanden | Vollsuite/SDK-IPK/Router-Live-Abnahme offen |

Details: `CHANGES-Go426.md`, `ABNAHME-Go426.md` und `INSTALL-Go426-YEAR-HISTORY.md`.

---

## Go425 – History-/Netlink-Runtime-Hot-Path

| Bereich | Ergebnis | Grenze |
|---|---|---|
| History-Zeilenvalidierung | Allocation-light Parser für das kompakte gespeicherte Row-Format; Legacy-Fallback für doppelte Schlüssel/pathologische Maps | Router-CPU-Gewinn muss live gemessen werden |
| History-Timestamp | Führendes `t`-Feld wird ohne JSON-Struct-Unmarshal gelesen | Nur für das feste kompakte History-Format |
| Interface-Indexauflösung | `ifindex`-Namen einmal aus `/sys/class/net` geladen; gecachter Fallback für nicht aufgelöste Indizes | sysfs-/Netlink-Verhalten auf OpenWrt-Router noch live abzunehmen |
| Lokaler Benchmark | 28,9 µs / 0 allocs gegenüber 1,87 ms / 4.644 allocs für eine synthetische Zeile | Build-Host-Mikrobenchmark, keine Routermessung |
| Validierung | History-/Persistenz-/Netlink-Regressionen, Test-Compile, Build, Vet, OpenWrt-Paketverifier und statischer ARMv7-Build bestanden | Vollständige Go-Suite und Router-Live-Profil nicht abgenommen |

Details: `CHANGES-Go425.md`, `RUNTIME-CPU-PROFILE-Go425.md`, `ABNAHME-Go425.md` und `INSTALL-Go425-CPU-HOTPATH.md`.

---

## Go420 – TLS-ALPN/SNI-Mismatch-Risikoparität

| Bereich | Ergebnis | Grenze |
|---|---|---|
| `NDPI_TLS_ALPN_SNI_MISMATCH` | Wird bei fehlendem SNI zusätzlich zu `TLS_MISSING_SNI` gesetzt, wenn ein ALPN-Token mit kleinem `h` beginnt | Case-sensitive nDPI-Heuristik; keine vollständige ALPN-Registry-Prüfung |
| ALPN-Angebote | Jeder Token der ersten ALPN-Extension wird geprüft | Mehrere ALPN-Extensions folgen der nDPI-First-Extension-Semantik |
| Risikobitmap | Bestehendes nDPI-Bit und Severity/Score werden verwendet | Netify-Risk-ID bleibt `None`, solange keine Upstream-ID belegt ist |
| Flow-Veröffentlichung | Integrationstest prüft beide Tuple-Richtungen | Nur der native TCP/TLS-Pfad |
| Validierung | Gezielte Tests, Build, Vet, Compile-only, ARMv7 und Paketverifierskripte bestanden | Vollsuite, volle Target-Matrix, SDK/IPK und Router-Live-Test nicht abgenommen |

Details: `CHANGES-Go420.md`, `PARITY-MATRIX-Go420.md`, `PORTIERUNGS-AUDIT-Go420.md`, `UPSTREAM-PARITY-Go420.md` und `ABNAHME-Go420.md`.

---

## Go419 – TLS-1.3-NON-PQC-FLOW-Risikoparität

| Bereich | Ergebnis | Grenze |
|---|---|---|
| ServerHello-Key-Share | Auswertung von TLS-1.3-Extension 51 | Nur sichtbare vollständige Key-Share-Einträge |
| Flow-Voraussetzung | ClientHello und finales ServerHello desselben Flows erforderlich | Server-only bleibt unklassifiziert |
| PQ-Hybride | Alle drei RFC-10024-ML-KEM-Gruppen sind ausgenommen | Kein pauschales Raten nicht sichtbarer Gruppen |
| HelloRetryRequest | Wird erkannt und schließt Extra-Packet-Prüfung nicht ab | Der endgültige ServerHello muss folgen |
| Risiko-Veröffentlichung | Bidirektionale Flow-Map | Keine unverifizierte Netify-Risk-ID |
| Validierung | Gezielte Regressionen, `go build`, `go vet`, statischer ARMv7-Cross-Build und OpenWrt-Verifierskripte bestanden | Vollsuite und echter SDK/IPK-Build nicht abgenommen |

Details: `CHANGES-Go419.md`, `PARITY-MATRIX-Go419.md`, `PORTIERUNGS-AUDIT-Go419.md`, `UPSTREAM-PARITY-Go419.md` und `ABNAHME-Go419.md`.

---

## Go418 – CPU-schonender Capture-Default

| Bereich | Ergebnis | Grenze |
|---|---|---|
| `dpi_capture_all_ports` Default | `0`; Full-Port-Capture nur noch opt-in | Nicht-standardisierte Ports können ohne Opt-in unbekannt bleiben |
| DNS/TLS/SNI und feste Portkandidaten | Bestehender BPF-Kompatibilitätsfilter bleibt erhalten | Keine vollständige Abdeckung aller TCP-/UDP-Ports |
| Bestehende UCI-Werte | Explizite Werte bleiben erhalten | Vorhandenes `1` muss bei Bedarf manuell auf `0` gesetzt werden |
| CPU-Effekt | Weniger Pakete werden an Go-Userspace geliefert | Keine reale Router-CPU-A/B-Messung |

Details: `CHANGES-Go418.md`, `PORTIERUNGS-AUDIT-Go418.md` und `ABNAHME-Go418.md`.

---

## Go417 – Test-/Konfigurationsparität

| Bereich | Ergebnis | Grenze |
|---|---|---|
| `NATIVE_DPI_ALL_PORTS` leer exportiert | Fällt auf UCI/Default zurück; explizit nichtleere ungültige Werte bleiben ungültig | Keine Änderung der Capture-Port-Allowlist selbst |
| DNS/TCP 40-Seed-Differential | Alle Seeds bleiben getestet; BusyBox-Referenz pro Protokollmodus gebündelt | Kein Ersatz für echte Router-PCAP-/Live-Mitschnitte |
| Domain-Updater API im E2E-Test | Lokaler HTTP-Fixture-Server; Produktions-API bleibt auf V2Fly; Statusquelle bleibt kanonisch | Kein echter GitHub-/Netify-Livedatensatztest im Release-Build |
| nDPI-Risikobitmap | Erlaubte Bits bis `NDPI_MAX_RISK-1`; erstes Bit oberhalb der Grenze wird verworfen | Netify-ID-Mapping für neuere nDPI-Risiken bleibt nicht gesetzt, sofern nicht verifiziert |
| Vollständige Go-Suite | `go test ./... -count=1 -timeout=160s`: PASS | OpenWrt SDK/IPK und Router-Live-Capture weiterhin offen |

Details: `CHANGES-Go417.md`, `PORTIERUNGS-AUDIT-Go417.md` und `ABNAHME-Go417.md`.

---

## Go412 – Capture-/DPI-CPU-Hotpath

| Bereich | Go412 | Grenze |
|---|---|---|
| TCP-BPF-Hotports | Erste acht TCP-Portkandidaten werden für Quell- und Zielport abwechselnd geprüft; HTTPS in beiden Richtungen wird früh angenommen | Keine Messung der realen Kernel-/R7800-CPU; lokaler BPF-Interpreter-Benchmark ist nur ein reproduzierbarer Vergleich |
| Filtergröße | 1.991 Instruktionen im statischen Grundfilter; maximaler dynamischer TFTP-Portbestand besteht weiterhin den 4.096-Instruktions- und Zulassungstest | Zielgerät kann durch Kernel-/Treiberbedingungen abweichen; kein Live-Attach auf Router durchgeführt |
| HTTPS-Filterarbeit | IPv4: 154→28 ausgeführte BPF-Instruktionen; IPv6: 149→24 | Testet ausgehende HTTPS-Tuple-Fixtures; andere Ports und volle Traffic-Mixe haben andere Laufpfade |
| VLAN/MAC/QUIC | Native comparable Tuple-Keys bzw. gecachte Map-Keys verhindern wiederholtes String-Formatieren; QUIC-Rückpakete nutzen 5-Tuple-Index | Die Export-/Kompatibilitäts-Maps bleiben Text; Speicher-/CPU-Profil auf dem Router offen |
| DPI-Dispatch/SNI | Immutable atomic registry snapshot vermeidet Registry-Mutex pro Paket; leere TCP-/UDP-Payloads überspringen SNI/QUIC-Metadatenlookups | Engine-State bleibt durch Capture-Owner serialisiert; kein Parallel-DPI-Dispatch |
| Erkennungssemantik | Portkandidaten und Paket-Zulassungen bleiben unverändert; Regressionen prüfen beide HTTPS-Richtungen und unzulässige Ports | Keine vollständige Live-Parität oder Routerlastmessung |

Details: `CHANGES-Go412.md`, `PORTIERUNGS-AUDIT-Go412.md` sowie die historischen Go410-/Go409-Matrizen.

---

## Go410 – Netify-Protokollnamen gegen den veröffentlichten Katalog

| Bereich | Go410-Portierung | Grenze |
|---|---|---|
| Soft-Dissector-Fallback | Fallback-IDs gegen den aktuellen veröffentlichten Netify-Protokollkatalog korrigiert; nicht gelistete IDs bleiben leer | Keine automatische Live-Synchronisierung oder versionsspezifische API-Abfrage |
| Netify-ID 15 | XDMCP-Paketdetektor bleibt; Netify-Label ist X-Windows Display | Interner nDPI-Detektorname unterscheidet sich vom aktuellen Netify-UI-Label |
| Beispiele für korrigierte Namen | 114=Microsoft SQL Server, 115=PPTP, 174=Real Time Messaging, 226=Git, 235=CSGO, 244=DTLS | Die aktuelle Tabelle deckt nur ergänzende IDs außerhalb der nativen Registry ab |
| Unbekannte IDs | Nicht gelistete, freie/retired IDs bekommen keinen irreführenden Namen | Sie bleiben in der Anzeige unklassifiziert |
| Erweiterte Protokolle | Nexon 432 ergänzt; Blizzard 433, LagoFast 434 und GearUP 435 über die native Registry | Nicht alle Katalogprotokolle besitzen einen nativen DPI-Detektor |
| Regressionen | Fallbacknamen, unbekannte IDs und XDMCP-/X-Windows-Display-Policy-Aliase getestet | Kein Live-Netify-Agent-API-Test mit versionsgebundenem Schlüssel |

Details: `CHANGES-Go410.md`, `PARITY-MATRIX-Go410.md` und
`PORTIERUNGS-AUDIT-Go410.md`.

---

## Go409 – OpenFlow-Vorrang vor der Blizzard-Heuristik

| Bereich | Go409-Portierung | Grenze |
|---|---|---|
| Blizzard / Hearthstone TCP | Die breite Längenfeldheuristik läuft erst nach spezifischeren generischen TCP-Erkennern | Keine vollständige Blizzard-/Hearthstone-Protokollvalidierung oder nDPI-1:1-Portierung |
| OpenFlow-Kollision | Regression für einen gültigen 8-Byte-OpenFlow-Header, der zuvor die Hearthstone-Längenbedingung erfüllte | Weitere unbekannte Heuristik-Kollisionen können ohne Protokollfixtures bestehen bleiben |
| Go408 Netify-IDs | WorldOfWarcraft 76, Blizzard 433, Xbox 47; ungültige Blizzard-Alias-ID 221 entfernt | Kein eigener DPI-Detektor für Xbox; keine WoW-Stream-Entschlüsselung |
| Blizzard UDP Capture | BPF-Kandidaten 1119/3724/8085 zusätzlich in UDP für IPv4 und IPv6 | Signaturprüfung bleibt Pflicht; zufällige Ports werden nicht pauschal geöffnet |
| Capture-to-flow-map | WoW-TCP und Rumble-UDP über BPF, Paketparser, DPI bis zur Flow-Map (IPv4/IPv6) | Kein privilegierter Live-Capture im lokalen Test |
| Go407-Hotpath/RakNet | SHA-256-Retransmission-Optimierung und RakNet (Netify 291 / nDPI 286) bleiben enthalten | Router-CPU-Wirkung und zufällige Roblox-Ports bleiben offen |

Details: `CHANGES-Go409.md`, `PARITY-MATRIX-Go409.md`, `PORTIERUNGS-AUDIT-Go409.md`, `CHANGES-Go408.md` und `PARITY-MATRIX-Go408.md`.

# Go403 – verhaltensneutrale Capture-Optimierung

| Bereich | Go403 | Grenze |
|---|---|---|
| AF_PACKET-Empfang | Wiederverwendbare 64-KiB-Puffer; die zusätzliche vollständige Paketkopie entfällt | Der Kernel-/Go-Übergang bleibt `Recvmsg`; kein PACKET_MMAP/TPACKET_V3 |
| Pufferbesitz | Eigentum bleibt bis zum Ende der synchronen Verarbeitung beim Capture-Consumer | Flow-/Fragment-Reassembly kopiert weiterhin Daten, die über das Paket hinaus benötigt werden |
| Quell-MAC | Feste 6-Byte-Repräsentation; Formatierung nur bei neuem/geändertem Mapping | Das persistierte Map-Format bleibt Text |
| Socket-Metadaten | Timestamp und VLAN-Auxdata in einem Control-Message-Durchlauf | Kernel-`time.Now()`-Fallback bleibt erhalten, falls kein Timestamp geliefert wird |
| BPF-Portsuche | Erste acht Kandidaten bleiben in deklarierter Reihenfolge; der Rest wird bis 80 Kandidaten balanciert geprüft | Größere dynamische Listen bleiben linear, um die 4096-BPF-Instruktionsgrenze zu wahren |
| Erkennungsverhalten | Exakt dieselben Protokoll-/Portkandidaten und Paket-Zulassungen wie Go401 | Keine DPI-, Zeit-, TTL- oder Timeoutänderung |

Die gezielten Capture-/BPF-/Puffer-Regressionen bestehen. Die vollständige
`internal/traffic`-Testsuite wurde nicht als Ganzes abgenommen. Ein statischer
ARMv7-Cross-Build für den R7800 ist separat erstellt; die CPU-Wirkung muss nach
Installation unter vergleichbarer Routerlast gemessen werden. Eine bestimmte
Reduktion wird nicht behauptet.

Details: `CHANGES-Go403.md`, `PARITY-MATRIX-Go403.md` und
`PORTIERUNGS-AUDIT-Go403.md`.

---

## Vorheriger Portierungsstand: Go401

# Go401 – SCTP Deferred-Reset-Barriere

| Bereich | Go401-Portierung | Grenze |
|---|---|---|
| SACK (Typ 3) | Feste Felder, Gap-Ack-Blöcke und Duplicate-TSNs validiert | Kein vollständiger Sender-SACK-Prozessor |
| Cumulative TSN Ack | Richtungsbezogen gespeichert; monotone 32-Bit-Seriennummernarithmetik | Keine Flight-Size-/Retransmit-Queue-Abrechnung |
| Type-13 Deferred Reset | Positive Response und kumulative ACK-Grenze müssen beide beobachtet sein | Keine echte Endpoint-Queue/Timer/Antworterzeugung |
| DATA/I-DATA nach Reset-Grenze | Betroffene Streams werden bis zum Reset-Abschluss aus DPI-Erkennung herausgehalten | Keine Replay-/Wiederzustellung im passiven Capture-Pfad |
| Association | INIT/INIT-ACK, Verification Tags, COOKIE-ECHO/ACK, Extension-Aushandlung und Stream-Anzahlen erfasst | Keine vollständige SCTP-TCB, Cookie-MAC-/Replay-Prüfung oder Multihoming |

## Weiterhin offen

- Vollständige SACK-/TCB-Semantik: Receiver Window, Gap-Ack-Reneging,
  Retransmission, Fast Retransmit, RTO, Flight Size und Congestion Control.
- Vollständige Deferred-Reset-DATA-Queue, Stream-spezifische Wiederfreigabe und
  Response-/Timer-/Retransmit-Automat.
- Vollständiges Association-weites TSN-Reset, simultane/überlappende Requests,
  Multihoming-/ASCONF-/Path-Management und Socket-Events.
- Vollständige nDPI-/Netify-Agent-Protokoll- und Eventparität.

Details: `CHANGES-Go401.md` und `PORTIERUNGS-AUDIT-Go401.md`.
