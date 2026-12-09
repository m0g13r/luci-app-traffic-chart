# Go339 – LISP, Zabbix, Munin, collectd, FIX und DRDA aus nDPI 4.14

Go339 ergänzt sechs weitere paketbezogene nDPI-4.14-Dissektoren im nativen
Go-DPI-Pfad. Netify-Protokoll-IDs, nDPI-Detector-IDs und Master-IDs bleiben
getrennte Namensräume. Es wurden weder CGO noch `libndpi` oder neue
Laufzeitabhängigkeiten eingeführt.

## Portierte Funktionen

| App | Netify-ID / Master | nDPI-Detector-ID | Quellregel |
|---|---:|---:|---|
| LISP | 236 / 236 | 236 | UDP: beide Ports 4341 oder beide 4342; TCP: Endpunkt 4342, mindestens 8 Payload-Bytes, Längenfeld ab Offset 2 mindestens so groß wie das aktuelle Payload-Paket und Abschlussmarker `e9 ad ac 9f` |
| Zabbix | 288 / 288 | 248 | TCP-Payload beginnt mit `ZBXD`; wie im nDPI-Dissector kein Porttest im Erkennungsprädikat |
| Munin | 311 / 311 | 329 | TCP-Payload beginnt mit `# munin node at `; fehlendes Newline oder leerer Hostname setzt `NDPI_MALFORMED_PACKET` |
| collectd | 171 / 171 | 298 | UDP; bis zu fünf bekannte collectd-Blöcke, mindestens drei gewöhnliche Blöcke; gesonderte AES256-Block-/Username-Längenprüfung |
| FIX | 230 / 230 | 230 | TCP-Payload länger als fünf Bytes und Quellmuster `8=FIX` oder `8=O<SOH>9=` |
| DRDA | 227 / 227 | 227 | TCP; 10-Byte-Header, Magic `0xd0`, Längenbeziehung `length == length2 + 6` und quellgetreue Behandlung eines eventuell angehängten Headerbereichs |

## Quellgetreue Details und Grenzen

- LISP UDP verlangt im nDPI-4.14-Quellcode ausdrücklich gleiche Quell- und
  Zielports 4341 oder 4342; ein üblicher Client-Ephemeralport plus Zielport
  4341 erfüllt diese spezielle Regel nicht. Die Go-Portierung bildet diese
  ungewöhnliche Bedingung unverändert ab.
- LISP/TCP untersucht nur die sichtbare aktuelle Payload und verlangt den
  Abschlussmarker `e9 ad ac 9f`. Fragmentierte bzw. über TCP-Segmente verteilte
  LISP-Nachrichten werden nicht neu zusammengesetzt.
- Zabbix, Munin, FIX und DRDA sind im jeweiligen nDPI-Dissector nicht auf einen
  festen Port im Erkennungsprädikat beschränkt. Der Linux-BPF-Filter öffnet
  deshalb nur die üblichen Kandidaten TCP/10050 und TCP/10051 (Zabbix),
  TCP/4949 (Munin), TCP/9878 (häufiger FIX-Kandidat) sowie TCP/446 (DRDA).
  Benutzerdefinierte Ports werden dadurch nicht automatisch erfasst.
- TCP/446 ist der dokumentierte DRDA-Standardport. IBM nennt daneben TCP/447
  für IPSec-geschützte DDM-Kommunikation und TCP/448 für TLS-geschützte
  Kommunikation. Go339 öffnet nur 446 als Klartext-DRDA-Kandidat; die
  verschlüsselten Varianten werden nicht als DRDA klassifiziert.
- collectd validiert die bekannten Blocktypen, Blocklängen und den
  AES256-Sonderblock einschließlich Username-Längenfeld. Die vollständige
  nDPI-Metadatenextraktion/-Weitergabe bleibt offen: Munin-Hostname und
  collectd-Hostname/-Username werden nicht in `dpi.map` oder Flow-JSON
  übernommen; die collectd-Feldextraktion selbst ist noch nicht portiert.
- Die sechs Erkennungen sind paketbezogen; es wird keine allgemeine TCP-
  Reassembly hinzugefügt. Die Zustands- und Metadatenpfade von Z3950,
  FastCGI sowie weiteren noch nicht portierten Dissectoren bleiben offen.

## Netify-/nDPI-Identität

| App | Netify-ID | Netify-Master-ID | nDPI-4.14-Detector-ID |
|---|---:|---:|---:|
| LISP | 236 | 236 | 236 |
| Zabbix | 288 | 288 | 248 |
| Munin | 311 | 311 | 329 |
| collectd | 171 | 171 | 298 |
| FIX | 230 | 230 | 230 |
| DRDA | 227 | 227 | 227 |

Vorwärtszuordnung, `netifyDetectorByProtocolID`-Reverse-Mapping sowie
Text-/numerische Policy-Selektoren sind ergänzt. Die Netify-IDs wurden mit der
veröffentlichten Agent-4.5.13-Protokolltabelle (`nd-protos.h`) abgeglichen.
Damit ist keine vollständige Quellcodeparität des Netify-Agent-v5.2.0-Adapters
behauptet.

## Capturefilter

Der Linux-BPF-Kandidatenfilter lässt die üblichen Dienste in IPv4 und IPv6
passieren: TCP/4342, 4949, 9878, 10050, 10051 und 446 sowie UDP/4341, 4342 und
25826. Der TCP/50000-Kandidat wurde bewusst nicht aufgenommen: Der Filter
prüft beide Transportrichtungen; TCP/50000 würde deshalb auch zahlreiche
Verbindungen mit zufälligem Client-Quellport erfassen. Für DRDA wird stattdessen
der belegte Standardport 446 verwendet.

## Tests und Verifikation

Neue Go339-Tests prüfen die sechs Parser, zulässige/ungültige Header, Munin-
Malformed-Packet-Risiko, collectd-Blockgrenzen und AES256-Username-Längen,
Netify-IDs, Master- und Detector-IDs, Reverse-Mapping, Include-/Exclude-
Policies sowie IPv4-/IPv6-BPF-Kandidaten.

Erfolgreich ausgeführt:

- `GOPROXY=off go test ./internal/traffic -run 'TestNativeDPIIdentifiesGo339|TestNetifyGo339|TestNativeDPIGo339|TestNativeCaptureBPFIncludesGo339' -count=1`
- `GOPROXY=off go test ./internal/traffic -run 'TestNativeDPI|TestNetify|TestNativeCaptureBPFRestrictsDirectTransportPorts|TestNativeCaptureBPFIncludesGo33' -count=1`
- `GOPROXY=off go test ./... -run '^$' -count=1`
- `GOPROXY=off go build ./...`
- `GOPROXY=off go vet ./...`
- `GOPROXY=off go test ./internal/traffic/libinjection -count=1`

Der unselektierte `GOPROXY=off go test ./internal/traffic -count=1
-timeout=90s`-Lauf wurde versucht, überschritt aber das Tool-Zeitlimit und
lieferte kein Abschlussresultat. Die vollständige `internal/traffic`-Suite
gilt somit nicht als bestanden. Race-Test und echter OpenWrt-SDK-/IPK-Build
bzw. Routertest sind ebenfalls nicht als bestanden bestätigt; die Paketversion
bleibt `317`.

## Referenzen

- nDPI 4.14 Dissectoren:
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/lisp.c
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/zabbix.c
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/munin.c
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/collectd.c
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/fix.c
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/drda.c
  - https://github.com/ntop/nDPI/blob/4.14/src/include/ndpi_protocol_ids.h
- Netify Agent 4.5.13-Protokolltabelle:
  - https://github.com/Open-Core-Initiative/netify-agent/blob/4.5.13-final/include/nd-protos.h
- IBM-Dokumentation zum DRDA-Port:
  - https://www.ibm.com/docs/en/i/7.6.0?topic=network-ports-port-restrictions
