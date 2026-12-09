# Go273 – Netifyd/nDPI-Protokollkompatibilität und Flow-Lifecycle

Go273 setzt die Portierung ausdrücklich an der Netifyd-/nDPI-Schnittstelle fort. Der neue Code bildet einen abgegrenzten Teil des öffentlichen Netify-Agent-Adapters nach; es handelt sich noch nicht um einen Ersatz für die vollständige nDPI-Laufzeit.

## Portierte Netify-Protokollsemantik

- Netify-eigene Protokoll-IDs werden getrennt von nDPI-internen Detektor-IDs geführt.
- Erkannte Protokolle enthalten nun Anwendungs-Protokoll-ID und Master-Protokoll-ID. Beispiele: `HTTPS=196/TLS=91`, `DOT=260/TLS=91`, `SMTPS=29/TLS=91`, `IMAPS=51/TLS=91`, `MQTTS=258/TLS=91`, `mDNS=8/DNS=5` und `LLMNR=154/DNS=5`.
- Die historische Netify-TLS-Port-Remapping-Tabelle wird erst nach einer vollständig validierten TLS-ClientHello angewandt. Port 443 alleine erzeugt kein HTTPS-Label. ALPN überschreibt die historische Dienstportzuordnung nicht.
- `native_dpi_protocols` aus UCI beziehungsweise `NATIVE_DPI_PROTOCOLS` aus der Umgebung bildet die nDPI-Bitmasken-Semantik der Netify-`[protocols]`-Sektion ab: `ALL=include/exclude`, Netify-Protokoll-ID-Auflösung und Rückabbildung auf den zugrunde liegenden nDPI-Detektor.
- Die Policy filtert Detektor-IDs, nicht Flow-Labels. Damit sperrt `TLS=exclude` auch HTTPS/SMTPS/DoT-Labels, die aus dem TLS-Detektor plus Dienstport-Remapping entstehen. `HTTPS=include` oder die numerische Netify-ID 196 kann den TLS-Detektor nicht unabhängig aktivieren, weil diese synthetischen Dienstport-Labels keine eigene nDPI-Bitmaske haben.
- DNS, mDNS und LLMNR behalten getrennte Detektorbits; ein DNS-Override wird nicht künstlich auf mDNS/LLMNR vererbt.
- Numerische Selektoren folgen `strtoul(..., base=0)` (dezimal, Hex und Oktal) und werden wie Namen über die verfügbare Netify-ID→nDPI-ID-Tabelle aufgelöst. Nicht abbildbare oder unbekannte Selektoren werden ignoriert. Der Go-Prozess kann mit `ALL=include` nur tatsächlich vorhandene Go-Dissektoren klassifizieren. Fehlerhafte Richtlinien deaktivieren die native DPI sicher.

## Netifyd-DPI-Engine-Lifecycle

- Ein Go-Engine-Vertrag mit Name, Priorität, Paketdispatch, dynamischen UDP-Ports und Flush-Lifecycle ist ergänzt.
- Die zentrale Engine-Registry registriert Engines und sortiert sie stabil nach Priorität. Jedes Paket wird an **alle** registrierten Engines weitergegeben; ein Treffer im Protokoll-Engine unterdrückt nicht die TLS-/SNI-Metadaten-Engine. Der Dispatch ist synchron und prioritätsgeordnet, nicht parallel.
- Der native TCP/UDP-Protokoll-Dissector ist die erste Registry-Engine. Sein bidirektionaler Flow-State enthält Paket-/Bytezähler, `max_detection_pkts`, Detection-complete, Extra-Packet-Wartefenster und Give-up-Zustand.
- Der zuvor separat aufgerufene SNI-/TLS-/QUIC-Metadatenpfad ist als zweite Registry-Engine `netify-tls-metadata` integriert. Sie verarbeitet validierte TCP-TLS-ClientHello-/ServerHello-Pakete und QUIC-Initials, verwaltet ihre SNI-/JA3-/JA4-Zustände separat und veröffentlicht ihre Maps über denselben Registry-Flush-Lifecycle.
- Dynamische UDP-Ports werden über alle Engines zusammengeführt. Jeder Engine-Flush läuft auch dann, wenn ein anderer Engine einen Fehler meldet.
- Noch fehlen die eigentliche nDPI-Engine und der native Skeleton-Engine aus Netify v5, ebenso deren originales Flow-State-/Event-Modell.

## End-to-End-Flow-Integration

- `dpi.map` verwendet ein erweitertes 5-Spaltenformat: Tuple, App-Label, Netify-Protokoll-ID, Master-ID und Ablaufzeit. Der Reader bleibt rückwärtskompatibel mit dem früheren 3-Spaltenformat.
- Der Aggregator liest die IDs, prüft die Tuple-/NAT-Konsistenz und erhält die Protokollpaarung bis zur Flow-Ausgabe.
- Flow-Zeilen können `dpi_protocol`, `dpi_protocol_id`, `dpi_master_protocol` und `dpi_master_protocol_id` enthalten. Die Felder werden ausschließlich für eine tatsächlich native DPI-Klassifikation ausgegeben; höher priorisierte Netify-/Domain-Labels bekommen keine fremden IDs.
- Der Aggregate-Fastpath überspringt `native-dpi`-Flows nicht mehr. Die kurzlebige `dpi.map`-Zuordnung wird pro Poll erneut geprüft, damit abgelaufene Einträge und geänderte Richtlinien wirksam werden.
- IPv4-/IPv6-AF_PACKET-BPF enthält die TLS-Dienstports der Netify-Remapping-Tabelle in beiden Transportrichtungen; die Payload-Validierung bleibt zwingend.

## Konfiguration

Beispiel in `/etc/config/trafficchart`:

```uci
config trafficchart 'global'
    option native_dpi_protocols 'ALL=exclude,TLS=include,Redis=include'
```

Alternativ kann `NATIVE_DPI_PROTOCOLS` gesetzt werden. Ein gesetzter Environment-Wert hat Vorrang vor UCI.

## Verifikation

- Netify-Protokoll-/Master-ID-Mapping und historische TLS-Dienstporttabelle: gezielte Tests bestanden.
- Include-/Exclude-Richtlinien, `ALL`, Netify-ID→nDPI-Detektor-Rückabbildung, TLS-Port-Remap und numerische Selektoren und Fail-Closed-Verhalten: gezielte Tests bestanden.
- TLS-ClientHello über TCP-Segmente und TLS-Records: gezielte Tests bestanden.
- `dpi.map`-Roundtrip, Legacy-Format, Aggregator-Integration und Flow-Metadaten: gezielte Tests bestanden.
- Fastpath-Revalidierung für native DPI-Flows: Regressionstest bestanden.
- Native DPI-/Capture-BPF-Tests mit Race-Detector: bestanden.
- Multi-Engine-Ende-zu-Ende: ein einzelnes TLS-ClientHello erzeugt gleichzeitig HTTPS-Klassifikation (`dpi.map`) und SNI/JA3-Metadaten (`sni.map`/`tlsfp.map`); Registry-Flush persistiert alle drei Dateien.
- SNI-Engine-Negativtest: nicht angeforderte ServerHello-Antworten und fragmentierte Frames werden abgewiesen.
- Race-Detector auf dem kombinierten Registry-/Native-DPI-/TLS-Metadaten-Testset: bestanden.
- `go test ./... -run '^$'`, `go vet ./...`, `go build ./...`, `go mod verify`: bestanden.
- Statische CGO-freie Linux-Cross-Builds: AMD64, ARM64, ARMv7 und MIPSLE-softfloat bestanden.
- OpenWrt-Rezept/Layout, Legacy-/versionierte-Go-Toolchain-Mocks, R7800-ARMv7-Buildmock und separater R7800-SDK-Helfermock: bestanden.
- Vollständiges `go test ./... -count=1`: Timeout nach 300 Sekunden; `cmd/trafficchartd` bestand, `internal/traffic` wurde nicht fertig.

## Bewusste Grenzen

- Go273 importiert und linkt weiterhin **kein** libndpi und enthält keine nDPI-Signaturtabellen oder originalen nDPI-Dissektoren. Die bisherigen Go-Recognizer sind unabhängige Parser auf Basis öffentlicher Protokollformate.
- Noch nicht portiert sind der vollständige nDPI-Zustandsautomat samt `ndpi_detection_process_packet`/`ndpi_detection_giveup`, vollständige Protokoll-/Applikations- und Kategorien-Datenbanken, nDPI-Risk-Bits und Risk-Scores, alle protokollspezifischen Flow-Metadaten sowie die gesamte Netifyd-Plugin-/Capture-/Conntrack-Lifecycle-Architektur.
- Netify Agent v5.2.9 beschreibt eine priorisierte Multi-Engine-DPI-Architektur mit Engine-Registry. Go273 enthält zwei unabhängige Go-Engines (Protokollklassifikation und TLS/SNI-Metadaten) und dispatcht an beide. Das ist noch keine vollständige Engine-Auswahl: ein nDPI-gebundener Engine, der native Skeleton-Engine sowie das originale Flow-State-/Event-Modell fehlen.
- Die historische Protokoll-ID-/Master-/Port-Kompatibilität basiert auf dem öffentlich auffindbaren Netify-Agent-4.5.13-Adapter. Sie darf nicht als vollständige Parität mit Netify Agent v5.2.9 oder proprietären Folgeversionen ausgegeben werden.
- Die vollständige Laufzeittestsuite, echter OpenWrt-SDK/IPK-Build und Router-/NSS-/PPE-Hardwareabnahme bleiben separate Abnahme-Gates.
