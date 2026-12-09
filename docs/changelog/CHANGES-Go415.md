# Go415 – zusätzliche nDPI-6.0-inspirierte DPI-Erkennung

Stand: 4. Dezember 2026.

## Native Payload-Dissectoren

Go415 ergänzt den eigenständigen CGO-freien Go-Dissector um streng begrenzte
Erkennung für:

- JSON: vollständige, gültige Top-Level-Objekte und Arrays bis 64 KiB;
- MessagePack: vollständige Werte mit Limits für Größe, Rekursion und Knoten;
- Meshtastic: `0x94c3`-Framing, exakte Längenprüfung und begrenzte Protobuf-Prüfung;
- SBE: Simple Open Framing Header, Encoding-Typ, Frame-Länge und Block-Länge;
- Iris: TCP/1972-Rahmenlänge und eine Allowlist bekannter Nachrichtentypen;
- NetMotion: zustandsbehaftete UDP-IMP-Erkennung mit stabilen, richtungsabhängigen
  Connection-IDs und Session-Tokens;
- Nebula: Versions-, Typ-, Subtyp-, Reserved- und Message-Counter-Prüfung;
- Yggdrasil: `meta\0`-Preamble und validierter WebSocket-Subprotocol-Header;
- Discord Call: UDP-Magic-Handshake und response-gated 74-Byte-Handshake.

Die Erkennung ist bewusst nicht einfach portbasiert. Ungültige, abgeschnittene
oder zu kleine Frames werden nicht als Treffer ausgegeben. Parser besitzen
harte Größen-/Tiefenlimits.

## TLS-App-Verfeinerung

Auf Basis eines vollständig geparsten TLS-ClientHello werden zusätzliche
nDPI-6.0-inspirierte SNI-Regeln angewandt:

- GitHub Copilot, GitHub Packages und GitHub Actions (ausgewählter Satz
  veröffentlichter nDPI-Hostmatches);
- YouTube Kids;
- Proton, ProtonVPN, ProtonMail, ProtonPass, ProtonDrive, ProtonCalendar,
  ProtonDocs, ProtonWallet, ProtonLumo und ProtonMeet.

Die ALPN-Feinzuordnung erkennt außerdem AnyDesk und libp2p über die in nDPI
verwendeten Präfixe `anydesk/`, `/yamux/` und `libp2p`. SNI wird nur exakt oder
an einer DNS-Labelgrenze zugeordnet. Die Hotpath-Suffixsuche verwendet eine
vorinitialisierte Map und erzeugt keine pro-Paket-Regelliste.

## Policy und Netify-IDs

Die neuen Anwendungen sind im Netify-Policyparser als name-only Labels
registriert, weil für diese Erweiterungen keine verifizierten Netify-Protokoll-
IDs vorliegen. nDPI-Protokoll-IDs werden ausdrücklich nicht in Netify-IDs
umgedeutet. `ALL=exclude` und selektive Namensfreigaben bleiben unterstützt.

Der Netify-Soft-Dissector-Pfad führt bereits unterstützte `nsd`-Ausdrücke aus:
`labelengine.go` ruft `matchSoftDissector` auf; dieser ruft
`evaluateNetifySoftDissectorExpression` auf der dekodierten Regel auf.
Das ist eine Auswertung eines unterstützten Ausdruckssubsets, keine Garantie
für die vollständige Kompatibilität aller Agent-v5-Dateien oder Operatoren.

## Versionierung

Die Quellversion ist `Go415`; das OpenWrt-Paket ist auf `PKG_VERSION:=415`
synchronisiert. Go414s All-Port-Capture-, SNI-Reload- und QUIC-Fixes bleiben
unverändert enthalten.

## Lizenz-/Upstream-Hinweis

Die Erkennungsregeln wurden anhand öffentlich einsehbarer nDPI-6.0-Dissector-
und Match-Tabellen spezifiziert und in Go unabhängig umgesetzt. Die ergänzten
GitHub-/Proton-/YouTube-Hostmatches sind ein begrenzter Auszug der
entsprechenden nDPI-Tabellen, keine vollständige oder automatisch aktualisierte
Domain-Datenbank. Vor einer späteren direkten Übernahme von nDPI-Code sind die
nDPI-Lizenzbedingungen für den konkreten Stand zu prüfen.
