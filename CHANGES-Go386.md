# Go386 – DCE/RPC-v5-TCP-PDU-Fragment-Reassembly

Go386 erweitert den vorhandenen DCE/RPC-v5-TCP-Erkenner um RPC-eigene
PDU-/Call-Fragmentierung oberhalb des bestehenden TCP-Stream-Reassemblers.
Der bestehende RPC-v4/UDP-Erkenner bleibt unverändert.

## TCP-PDU-Parsing

- Der gemeinsame DCE/RPC-v5-Header wird in Big- und Little-Endian-DREP
  ausgewertet. Das DREP-Endianness-Bit ist maßgeblich; die historische
  Go385-Fixture mit leerem DREP wird nur dann als Little Endian behandelt,
  wenn nur diese Interpretation eine plausible begrenzte PDU-Länge ergibt.
- Fragmentlänge, PDU-Typ, Auth-Length, Call-ID und die für Request/Response/
  Fault relevanten Context-/Opnum-Felder werden vor Zugriffen validiert.
- Die Auth-Length-Grenze umfasst den festen acht Byte langen Common-Auth-
  Verifier zusätzlich zum Auth-Token.
- Der direkte Paket-Shortcut akzeptiert nur vollständige FIRST|LAST-PDUs.
  FIRST-/MIDDLE-/LAST-Fragmente laufen durch den zustandsbehafteten
  TCP-Reassembler und werden nicht vorzeitig als vollständige RPC-Nachricht
  klassifiziert.

## RPC-Call-Reassembly

- Fragmente werden pro TCP-Richtung nach Call-ID gehalten. Der geordnete
  TCP-Transport liefert die Reihenfolge; eine separate UDP-artige
  Fragmentnummern-Reihenfolge ist für diesen verbindungsorientierten Pfad
  nicht erforderlich.
- Eine neue FIRST-Fragmentfolge darf keine noch offene Folge derselben
  Call-ID überschreiben.
- PDU-Typ, DREP-/Byteorder, Context-ID und – bei Requests – Opnum müssen über
  die Fragmente hinweg übereinstimmen.
- Request-, Response- und Fault-Fragmente werden unterstützt. Die logischen
  Stub-Daten werden pro Call zusammengefügt; feste PDU-Kopfbereiche werden
  ausgelassen. Bei Requests wird `PFC_OBJECT_UUID` berücksichtigt.
- Auth-Padding und der Common-Auth-Verifier werden aus dem Stub-Ende entfernt,
  bevor die Fragmentdaten aneinandergefügt werden.
- Mehrere PDUs hintereinander in einem TCP-Stream werden unabhängig
  verarbeitet. Eine vollständige Einzel-PDU und eine vollständig
  zusammengesetzte FIRST/MIDDLE/LAST-Folge können `RPC` klassifizieren.

## Ressourcen- und Fehlergrenzen

- Höchstens 16 gleichzeitig offene RPC-Calls pro Richtung/Stream.
- Höchstens 256 PDU-Fragmente pro logischem Call.
- Höchstens 1 MiB zusammengesetzte Stub-Daten und 1 MiB kumulierte PDU-Bytes
  pro Call.
- Unvollständige PDU-Daten bleiben bis zum nächsten TCP-Segment erhalten.
  Ungültige Längen, Auth-Bereiche, PDU-Typ-/Context-/Opnum-Wechsel,
  doppelte FIRST-Fragmente oder Überschreiten der Grenzen verwerfen den
  aktuellen RPC-Reassembly-Zustand.
- Der bestehende TCP-Stream-TTL und die Stream-Purge-Logik begrenzen die
  Lebensdauer offener Calls.

## Grenzen

Go386 klassifiziert den Transport weiterhin als `RPC`; der zusammengesetzte
NDR-Stub wird nicht in Interface-UUIDs, Opnums, NDR32/NDR64-Strukturen oder
Anwendungssemantik decodiert. Nicht enthalten sind SMB-Named-Pipe-
Desegmentierung, RPC-over-HTTP, DCE/RPC-v4-UDP-Fragmentierung und eine
vollständige RPC-Association-/Bind-Kontext-Tabelle. Weitere nDPI-/Netify-
Agent-Parität bleibt offen.

## Abnahmegrenzen

Die geänderten Go-Dateien wurden mit `gofmt` formatiert. Der Quellstand wurde
statisch nach Versionskonsistenz und Archivstruktur geprüft; die ZIP-Datei
wird separat auf Lesbarkeit geprüft. Kein Go-Build, keine Regressionstests,
keine Fehlerkorrekturrunde und keine Routerinstallation oder Routertests
wurden ausgeführt, entsprechend der zurückgestellten Abnahmevorgabe.
