# Go408 – Netify-ID-Korrektur und Blizzard-UDP-Capture

Go408 schließt zwei Integrationslücken aus Go407. Die Korrekturen bleiben im
bestehenden AF_PACKET-/Native-DPI-Pfad; es wird kein zweiter Capture-Prozess
oder alternativer Parser eingeführt.

## Netify-Protokoll-IDs

Der aktuelle offizielle Netify-Protokollkatalog führt World of Warcraft als ID
**76**, Blizzard als ID **433** und Xbox als ID **47**. Go407 hatte die IDs 47
und 221 fälschlich WorldOfWarcraft bzw. Blizzard zugeordnet. Go408 korrigiert
die Konstanten, die numerische Selector-Auflösung und die Fallback-Anzeigenamen.
Die alte Fallback-Zuordnung von 221 zu BLIZZARD wird entfernt. Ein Include für
47 (Xbox) oder 221 darf den gemeinsamen nDPI-Blizzard-Detektor nicht mehr
aktivieren. Die App-Namen WorldOfWarcraft und Blizzard sowie ihre aktuellen
numerischen IDs steuern weiterhin denselben nDPI-4.14-Detektor 213.

Quelle für die IDs (gegen den aktuellen Netify-Katalog geprüft am 2026-12-03):

- https://www.netify.ai/documentation/agent/protocols/catalog/world-of-warcraft
- https://www.netify.ai/documentation/agent/protocols/catalog/blizzard
- https://www.netify.ai/documentation/agent/protocols/catalog

## UDP-Capture

Die UDP-BPF-Portkandidatenliste enthält jetzt ebenfalls **1119, 3724 und 8085**.
Das ergänzt die bereits vorhandenen TCP-Kandidaten. Die Öffnung gilt für IPv4
und IPv6; die DPI-Engine veröffentlicht weiterhin nur dann ein Label, wenn
die vollständige Rumble-Payload-Signatur übereinstimmt. Unbekannte UDP-Ports
werden nicht pauschal freigegeben.

## Regressionen

- Netify-Registry: WorldOfWarcraft=76 und Blizzard=433; beide führen zum
  nDPI-Detektor 213.
- Veraltete numerische Selector-IDs 47 und 221 aktivieren den Blizzard-
  Detektor nicht mehr. Die Fallback-Anzeige nennt ID 47 Xbox; ID 221 wird
  nicht mehr als Blizzard ausgegeben.
- UDP-BPF: 1119/3724/8085 werden für IPv4 und IPv6 angenommen; ein nicht
  konfigurierter UDP-Port bleibt verworfen.
- BPF→Parser→DPI→Flow-Map: WoW-TCP und Rumble-UDP werden für IPv4 und IPv6
  durch die tatsächlichen Paketfunktionen verfolgt. Die Flow-Map enthält den
  jeweiligen App-Namen und die korrigierte Netify-ID.

## Abnahmegrenzen

Die Go408-Regressionen sind lokale Unit-/Integrationstests gegen den erzeugten
Classic-BPF-Bytecode und die Native-DPI-Flow-Map. Sie ersetzen keinen
privilegierten AF_PACKET-Live-Capture, keinen echten OpenWrt-SDK-/IPK-Build und
keinen Test auf dem Zielrouter. Die Blizzard-Erkennung bleibt eine begrenzte
Signaturportierung, kein vollständiger Spiel-Protokolldecoder.
