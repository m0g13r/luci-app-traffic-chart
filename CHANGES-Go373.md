# Go373 – Sonos, DingTalk, Paltalk und MikroTik/MNDP

Go373 ergänzt vier eigenständige nDPI-4.14-Paketdissektoren in der nativen Go-DPI-Engine. Die Signaturen werden im bestehenden TCP-/UDP-Dispatch ausgewertet; positive Erkennungen werden mit Netify-Protokoll-/Master-ID, Anwendungsmapping (falls katalogisiert), Kategorie und Flow-Policy veröffentlicht.

## Portierte Paketregeln

### Sonos – nDPI 430, Netify 426

- IPv4 und UDP.
- Das 48-Byte-Format passt, wenn Quell- oder Zielport 12301 ist.
- Bei anderen Payloadlängen passt Zielport 7080 mit `payloadLen < 200` oder `1000 < payloadLen < 1100`.
- Das nDPI-C-Dissektorfragment prüft außerdem `!ndpi_is_public_ipv4(dst)` und verwirft IPv4-Multicast. Die Go-Portierung beschränkt sich auf private, Loopback-, Link-Local-Unicast- und unspecified-Ziele plus Multicast-Ausschluss. Sie beansprucht nicht, die vollständige nDPI-Public-IPv4-Liste bitgenau nachzubilden.
- Wie im Quell-Dissektor wird Sonos nach dem ersten geeigneten UDP-Payloadversuch ausgeschlossen, unabhängig davon, ob dieser erste Versuch passt.

Netify: Protocol/Master 426, `SONOS`, Kategorie Infrastructure 9/`infrastructure`; Application 10364, `netify.sonos`, Device/IoT 33/`device-iot`.

### DingTalk – nDPI 431, Netify 427

- TCP mit Payload, ohne Dienstportbindung.
- Payload muss länger als 90 Bytes sein und mit `0x10` beginnen.
- Die Big-Endian-Felder an den Offsets 2, 6, 10 und 14 müssen `0x87800100`, `0x01000200`, `0x02646b03` und `0x0020` ergeben.
- Ein ungültiger erster Kandidat schließt diesen Detektor flowlokal aus.

Netify: Protocol/Master 427, `DINGTALK`, Kategorie Messaging 24/`messaging`; Application 12112, `netify.dingtalk`, Business 5/`business`.

### Paltalk – nDPI 432, Netify 428

- TCP mit Payload, ohne Dienstportbindung.
- Format A: genau 20 Bytes, `uint32be(payload[8:12]) == 0x00020001` und `uint32be(payload[16:20]) == 0x5afdffff`.
- Format B: genau 22 Bytes, `uint32be(payload[2:6]) == 0x24c2e80b` und `uint32be(payload[17:21]) == 0x5b732b00`.
- Ein ungültiger erster Kandidat schließt diesen Detektor flowlokal aus.

Netify: Protocol/Master 428, `PALTALK`, Kategorie Messaging 24/`messaging`; Application 12113, `netify.paltalk`, Messaging 17/`messaging`.

### MikroTik/MNDP – nDPI 437, Netify 429

- UDP-Zielport 5678.
- IPv4-Ziel muss `255.255.255.255` oder das IPv6-Ziel muss im `ff02:0000::/32`-Link-Local-Multicast-Präfix liegen.
- Payloadlänge muss mindestens 8 Bytes betragen.
- Der nDPI-Dissektor läuft danach durch TLV-Felder; die Go-Portierung führt denselben begrenzten Framing-Loop aus. Die Klassifikation wird aber – wie im C-Dissektor – nicht vom Inhalt der einzelnen TLVs abhängig gemacht. Die Gerätefelder werden derzeit nicht in Netify-Flow-Metadaten ausgegeben.
- Nicht-Broadcast-Flows werden ausgeschlossen. Broadcast-Datagramme an einen anderen Zielport werden nicht klassifiziert, schließen den Detektor aber nicht aus; ein späterer Port-5678-Versuch bleibt möglich.

Netify: Protocol/Master 429, `MNDP`, Kategorie Networking 14/`networking`. Für MNDP wird keine App-ID eingetragen.

## TCP-Retransmission-Filter

Die nDPI-Registrierungen für DingTalk und Paltalk verwenden TCP-Payload ohne Retransmissions. Go373 speichert pro Flow und Richtung bis zu acht Segment-Fingerprints aus Sequenznummer, Länge und SHA-256-Digest. Exakt identische Segmente werden nicht erneut an diese beiden Signaturen weitergegeben. Der Ring ist begrenzt; er ersetzt keine allgemeine TCP-Stream-Reassembly.

## Tests und Verifikation

Neue Tests decken die positiven Signaturen, Grenzlängen, falsche Marker/Felder, TCP-/UDP-Transportbindung, Flow-Ausschlusszustände, UDP-Broadcast-Regeln, IPv4/IPv6-MNDP, Retransmissionen, Policy-Selector, Reverse-Mapping, `dpi.map`-Einträge und Netify-Flow-Kategorien ab.

Verifiziert wurden gezielte Go373-Regressionstests mit Go 1.23.2 und einem temporären Compile-Stub für `github.com/corazawaf/libinjection-go` v0.2.2 außerhalb des Projektarchivs. Der Stub meldet keine SQLi und bestätigt daher keine SQLi-Erkennung oder reale LibInjection-Integration. Die vollständige unselektierte Testsuite mit echter LibInjection-Abhängigkeit, ein realer SDK-/IPK-Build und Router-/NSS-Hardwaretests sind nicht als bestanden ausgewiesen. OpenWrt-SDK-Orchestrierungstests verwenden Fixtures; sie ersetzen keinen tatsächlichen SDK-Build.

**OpenWrt 24.10 bleibt Mindestversion.** `go.mod` bleibt auf Go 1.22 und wird nicht angehoben.

## Quellreferenzen

- nDPI 4.14 IDs: https://github.com/ntop/nDPI/blob/4.14/src/include/ndpi_protocol_ids.h
- nDPI 4.14 Sonos: https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/sonos.c
- nDPI 4.14 DingTalk: https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/dingtalk.c
- nDPI 4.14 Paltalk: https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/paltalk.c
- nDPI 4.14 MikroTik: https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/mikrotik.c
- Netify Protocol Catalog: https://www.netify.ai/documentation/agent/protocols/catalog
- Netify Application Catalog: https://www.netify.ai/documentation/agent/applications/catalog
