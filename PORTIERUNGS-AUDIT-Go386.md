# Portierungs-Audit Go386

## In diesem Stand ergänzt

- DCE/RPC-v5-TCP-PDU-Parsing in Big-/Little-Endian-DREP.
- Trennung zwischen vollständigen Einzel-PDUs und RPC-eigener
  FIRST/MIDDLE/LAST-Fragmentierung.
- Call-ID-basierter, richtungsgebundener Reassembly-State mit Prüfung von
  PTYPE, DREP/Byteorder, Context-ID und Request-Opnum.
- Zusammensetzung der Request-/Response-/Fault-Stub-Daten. Auth-Padding und
  Common-Auth-Verifier werden abgeschnitten; Request Object UUID wird bei der
  Body-Grenze berücksichtigt.
- Mehrere aufeinanderfolgende PDUs in einem TCP-Stream.
- Begrenzung auf 16 offene Calls, 256 Fragmente und 1 MiB pro Call.
- OpenWrt-Paketversion, `VERSION`, Release-Prüfscripts, README und Paritätsmatrix
  auf Go386 synchronisiert.

## Weiterhin offen

- Vollständige nDPI-Protokoll- und Risikoabdeckung sowie vollständige
  `ndpi_detection_giveup()`-/Extra-Packet-Semantik.
- DCE/RPC-Interface-Bind-/Alter-Context-Auswertung, Association-Group-State,
  UUID-/Opnum-/NDR32-/NDR64-Decodierung und RPC-over-HTTP.
- DCE/RPC-v4-UDP-Fragment-Reassembly sowie SMB-Named-Pipe-Desegmentierung.
- Vollständige SCTP-Association-/CRC32c-/TSN-Semantik und weitere
  SCTP-basierte Dissector-Pfade.
- Interfacegebundene MAC-/Rollenklassifizierung und weitere Layer-2-
  Encapsulationspfade.
- Vollständige Netify-Plugin-, Capture-, Conntrack-Rekey-/NAT-/Expiry- und
  Event-Lifecycle-Semantik.
- GTPv2: im Netify-Agent-Referenzcode 4.5.13 als TODO dokumentiert und somit
  eigenständige Erweiterung statt Port eines vorhandenen Referenzpfades.
- Vollständige 1:1-Parität mit Netify Agent 4.5.13/nDPI ist nicht erreicht.

## Nicht ausgeführt

Keine Routerinstallation oder Routertests. Kein Go-Build, keine Code-
Regressionstests und keine Fehlerkorrekturrunde. Geänderte Go-Dateien wurden
mit `gofmt` formatiert; geprüft werden stattdessen Dateiinventar,
Versionskonsistenz und ZIP-Integrität.

Details: `CHANGES-Go386.md` und `PARITY-MATRIX-Go386.md`.
