# Portierungs-Audit Go387

## In diesem Stand ergänzt

- VLAN-spezifische Capture-MAC-Zuordnung mit zusammengesetztem IP-/VLAN-Key.
- `capture_mac.map` schreibt bei bekannter VLAN-Metadatenlage eine dritte
  VLAN-ID-Spalte; unscoped Einträge behalten das bisherige zweispaltige Format.
- Der Loader liest beide Formate und verwirft ungültige VLAN-IDs.
- Netify-Flow-JSON und Soft-Dissector verwenden den VLAN-spezifischen Treffer
  vor dem unscoped Legacy-Fallback.
- Ethernet-Quell-MACs werden dem äußeren Capture-IP-Paket zugeordnet und
  nicht fälschlich mit inneren GTP-U-Teilnehmeradressen verknüpft.
- Neue Quelltests für VLAN-Trennung, Legacy-Fallback und Persistenz-Roundtrip.
- `VERSION`, OpenWrt-Paketversion, Prüfscript, README und Paritätsmatrix auf
  Go387 synchronisiert.

## Weiterhin offen

- Vollständige nDPI-Protokoll-/Risikoabdeckung und
  `ndpi_detection_giveup()`-/Extra-Packet-Semantik.
- DCE/RPC Bind-/Association-/UUID-/Opnum-/NDR32-/NDR64-Semantik,
  RPC-over-HTTP, SMB-Named-Pipe und DCE/RPC-v4-UDP-Reassembly.
- Vollständige SCTP-Association-/CRC32c-/TSN-Semantik.
- Ziel-MAC-Ermittlung, vollständiger Ethernet-/Layer-2-Capture und
  interfacegebundene MAC-/Adressklassifizierung.
- Netify-Interfaceinventar und explizite LAN-/WAN-Rollenmetadaten.
- Vollständiger Netify-Plugin-, Capture-, Conntrack-Rekey-/NAT-/Expiry- und
  Event-Lifecycle.
- GTPv2 bleibt im Netify-Agent-Referenzstand 4.5.13 ein TODO; es ist kein
  Port eines dort implementierten Funktionspfades.
- Keine vollständige 1:1-Parität mit Netify Agent 4.5.13 oder nDPI.

## Nicht ausgeführt

Kein Go-Build, keine Quelltests/Regressionstests, keine Fehlerkorrekturrunde,
keine Routerinstallation und keine Routertests. Die geänderten Go-Dateien
wurden mit `gofmt` formatiert; geprüft werden stattdessen Versionskonsistenz,
Dateiinventar und ZIP-Integrität.

Details: `CHANGES-Go387.md` und `PARITY-MATRIX-Go387.md`.
