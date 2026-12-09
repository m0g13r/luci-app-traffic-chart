# Upstream-Abgleich: nDPI 6.0 und Netify Agent v5 (Go415)

Stand: 4. Dezember 2026.

## nDPI 6.0

Der offizielle nDPI-6.0-Release vom 28. August 2026 ergänzt unter anderem
allgemeines JSON und MessagePack, Meshtastic, SBE, Iris, libp2p, NetMotion,
Proton-Dienste, YouTube Kids, GitHub Copilot/Packages/Actions, Yggdrasil,
Nebula und Discord Audio-/Video-Call-Erkennung. Go415 portiert einen
abgegrenzten, in der Tabelle `PARITY-MATRIX-Go415.md` beschriebenen Teil davon
in eigene begrenzte Go-Prüfer.

| nDPI-6.0-Bereich | Go415 |
|---|---|
| Generic JSON / MessagePack | Gültige vollständige Payloads und harte Parserlimits |
| Meshtastic / SBE / Iris | Rahmen-/Protobuf-/Message-Type-Prüfer |
| NetMotion / Nebula / Yggdrasil | Struktur- bzw. zustandsbasierte Prüfer |
| Discord Call | Response-gated UDP-Handshake-Erkennung |
| GitHub/YouTubeKids/Proton Apps | Ausgewählte SNI-Hostregeln für ClientHello |
| AnyDesk / libp2p | Ausgewählte ClientHello-ALPN-Präfixregeln |
| Risk Engine / JA4 / USDT / OOTB-Plugins | Keine vollständige Portierung |

Die SNI-Hostregeln basieren auf dem aktuellen nDPI-Inhalt-Match-Kern und den
generierten GitHub-Hosttabellen. Der Hostmatch-Auszug ist nicht vollständig;
insbesondere GitHub Actions verwendet eine umfangreiche, upstream-generierte
Liste, von der hier nur ein begrenzter Satz enthalten ist. Hostmatching folgt
einer DNS-Labelgrenze und nicht einer beliebigen Substring-Suche.

Die implementierten Regeln wurden anhand der upstream-Protokollframing- und
Match-Referenzen in Go unabhängig umgesetzt. Dieses Projekt bindet weiterhin
kein `libndpi` ein; neue Labels verwenden keinen nDPI-ID-Wert als Netify-ID.

## Netify Agent v5

Netify trennt Protokollklassifizierung und dynamische App-Definitionen.
Protokolle sind im Agent kompiliert; Anwendungsdefinitionen kommen über
Signaturdateien. Die offizielle v5-Dokumentation nennt
`/etc/netifyd/netify-apps.dat` als Community-Datei und beschreibt für Community
ungefähr 200 Apps; kommerzielle Signaturen decken deutlich mehr Anwendungen ab.
Die Datei-Layout-Dokumentation nennt außerdem
`/etc/netifyd/netify-apps.conf` als Standardpfad für `path_app_config`.

Go415 übernimmt folgende Teile des bestehenden Go414-Ports:

- Der Community-Pfad wird erkannt; explizite Konfiguration hat Vorrang.
- Der bekannte Textdatensatzkern (`app`, `dom`, `net`, `xfm`, `nsd`) wird
  gelesen.
- `nsd` ist nicht nur dekodiert: `labelengine.go` ruft
  `matchSoftDissector(ctx)` auf und dieser wertet die dekodierte Expression
  mit `evaluateNetifySoftDissectorExpression` aus.
- Der Ausdrucksparser deckt eine getestete Teilmenge ab. Vollständige v5-
  Operator-, Feld-, Update-, Overlay-, Intelligence- und Lifecycle-Parität
  ist nicht belegt.
- Kein echter Netify-Agent-v5-Datensatz war in der gelieferten Quell-ZIP
  vorhanden; die Live-Datensatzkompatibilität bleibt daher ungetestet.

## Netify-ID-Grenze

Die neuen Anwendungslabels (unter anderem JSON, MessagePack, Meshtastic,
GitHub Copilot/Packages/Actions, YouTube Kids und Proton-Produkte) erhalten
keine geratenen Netify-IDs. Wo keine verifizierte öffentliche Netify-ID
vorliegt, speichert Go415 ein name-only Label mit Protokoll-/Master-ID 0.
Die Anwendungsnamen können weiter über Name-/ALL-Policy gesteuert werden.

## Ergebnis

Go415 verbessert den Erkennungsteilumfang sichtbar gegenüber Go414, aber die
vollständige Parität zu nDPI 6.0 und Netify Agent v5 bleibt offen. Der nächste
sinnvolle Abgleich erfordert eine rechtmäßig verfügbare, echte Netify-v5-
Community-Datei sowie Replay-PCAPs der zusätzlichen nDPI-Protokolle.

## Upstream-Quellen

- nDPI Releases / v6.0: https://github.com/ntop/nDPI/releases
- nDPI Changelog: https://github.com/ntop/nDPI/blob/dev/CHANGELOG.md
- nDPI protocol IDs: https://github.com/ntop/nDPI/blob/dev/src/include/ndpi_protocol_ids.h
- nDPI content matches: https://github.com/ntop/nDPI/blob/dev/src/lib/ndpi_content_match.c.inc
- nDPI GitHub Copilot/Packages/Actions domain tables: `src/lib/inc_generated/ndpi_domains_*_match.c.inc`
- Netify v5 Signature Updates: https://www.netify.ai/documentation/agent/v5/configuration/signature-updates
- Netify v5 CLI: https://www.netify.ai/documentation/agent/v5/interaction/cli
- Netify v5 File Layout: https://www.netify.ai/documentation/agent/v5/configuration/file-layout
