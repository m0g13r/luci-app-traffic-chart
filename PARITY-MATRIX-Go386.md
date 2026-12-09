# Paritätsmatrix Go386 – DCE/RPC-v5-TCP-PDU-Fragment-Reassembly

| Netify-/nDPI-Funktion | Go386-Port | Grenze |
|---|---|---|
| DCE/RPC-v5-TCP-Header | Big-/Little-Endian-DREP; vollständige PDU-Länge, Call-ID, Auth-Length und gültige PTYPEs | Nur TCP/v5 in diesem Schritt |
| Einzel-PDU-Erkennung | Direkter Shortcut verlangt vollständige FIRST|LAST-PDU | Unvollständige/fragmentierte PDUs gehen in Stream-State |
| RPC-Fragmentierung | FIRST/MIDDLE/LAST pro Richtung und Call-ID | TCP-Sequenzierung wird vorausgesetzt; keine Transport-Recovery nach Lücken |
| Fragment-Kohärenz | PTYPE, DREP/Byteorder, Context-ID und Request-Opnum werden verglichen | Keine vollständige Association-/Bind-/Presentation-Context-Semantik |
| Stub-Daten | Request-/Response-/Fault-Stub wird zusammengesetzt; Object-UUID-Flag berücksichtigt | Keine NDR32-/NDR64-Decodierung und kein UUID-/Opnum-Anwendungslookup |
| Authentisierung | Auth-Padding und 8-Byte Common-Auth-Verifier werden vom Stub-Ende abgeschnitten | Auth-Protokoll/Token wird nicht ausgewertet oder entschlüsselt |
| Mehrere PDUs | Mehrere aufeinanderfolgende vollständige oder fragmentierte PDUs im gleichen Stream | Erstes abgeschlossenes gültiges RPC klassifiziert den Flow |
| Ressourcen | 16 offene Calls, 256 Fragmente/Call, 1 MiB/Call | Große legitime Calls oberhalb der Limits werden verworfen |
| Transportgrenzen | Bestehender TCP-Stream-TTL/Purge wird verwendet | SMB Named Pipes, RPC-over-HTTP und DCE/RPC-v4-UDP-Fragmente bleiben offen |
| Abnahme | `gofmt`, Paketversions-/Dateiinventar- und ZIP-Integritätsprüfung | Go-Build, Regressionstests, Fehlerkorrekturen und Routertests zurückgestellt |

Der aktuelle Stand behauptet keine vollständige nDPI-/Netify-Agent-Parität.
Details: `CHANGES-Go386.md` und `PORTIERUNGS-AUDIT-Go386.md`.
