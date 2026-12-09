# Go407 – Blizzard/WoW-Port und redundanzfreier TCP-Hotpath

> Historischer Go407-Stand: Die hier genannten Netify-IDs 47/221 waren fehlerhaft. Go408 korrigiert sie auf WorldOfWarcraft 76 und Blizzard 433; ID 47 ist Xbox. Siehe `CHANGES-Go408.md`.

Go407 ergänzt die fehlende WoW-/Blizzard-Signaturerkennung im vorhandenen
Native-DPI-Dispatch und schließt einen unnötigen CPU-Pfad bei TCP-Flows.
Es entstehen weder ein zweiter Capture-Prozess noch ein paralleler Parser.

## Blizzard / World of Warcraft

- Netify-Protokoll-IDs: WorldOfWarcraft **47**, Blizzard **221**. Beide Namen
  teilen den nDPI-4.14-Detektor **213**, wie `blizzard.c` registriert ist.
- TCP: WoW-Login-Präfix `WORLD OF WARCRAFT CONNECTION`, Hearthstone-Längenfeld
  und die beiden exakten Overwatch2-Client-/Server-Payloads.
- UDP: die drei payloadbasierten Warcraft-Rumble-Muster aus nDPI 4.14.
- Flow-lokale `NDPI_EXCLUDE_PROTO`-Semantik: ein erfolgloser erster Payload
  beendet weitere Prüfungen dieses Detektors für den Flow.
- Policy: `WorldOfWarcraft`, `WORLDOFWARCRAFT` und `Blizzard` verwenden den
  gemeinsamen nDPI-Detektor-Bitwert und lassen sich über die vorhandene
  Include-/Exclude-Konfiguration steuern.
- BPF: TCP 1119 (Battle.net), 3724 (WoW-Login) und 8085 (üblicher
  World-Server-Port) als zusätzliche Kandidaten für IPv4 und IPv6.

Grenzen: Das ist die nDPI-4.14-Signaturportierung, kein WoW-Protokolldecoder.
Verschlüsselte World-Pakete werden nicht entschlüsselt oder anhand von
Opcodes analysiert. Die Blizzard-Zweige, die zuvor eine IP-basierte
Blizzard-Vermutung (`guessed_protocol_id_by_ip`) benötigen, werden nicht
nachgebildet, weil die aktuelle Go-Architektur dafür keine belegte
Blizzard-IP-Datenbank bereitstellt. UDP-Rumble-Signaturen werden nur auf
Paketen erkannt, die der bestehende UDP-Capture-Filter bereits zulässt;
zusätzliche dynamische UDP-Portbereiche werden bewusst nicht geöffnet.

## TCP-Retransmission-Hotpath

Der gemeinsame Fingerprint-Filter für DingTalk, Paltalk, eDonkey, XDMCP und
Gnutella prüft jetzt vor dem SHA-256-Aufruf die flowlokalen Exklusionsflags und
die vorhandene Protokoll-Policy. Sind alle fünf Detektoren entweder deaktiviert
oder im Flow ausgeschlossen (und der Flow noch nicht unklassifiziert), wird
kein Fingerprint mehr berechnet. Die fünf ursprünglichen Erkennungsregeln,
die begrenzte 8-Segment-Historie und die Retransmission-Semantik bleiben
unverändert. Gnutellas absichtliche Wartefälle für kurze Payloads und `GIV`
halten den Filter aktiv.

## Tests

- `native_dpi_blizzard_test.go`: WoW-/Hearthstone-/Overwatch2-TCP-Muster,
  Warcraft-Rumble-UDP-Muster, Flow-Exklusion, Policy-Aliase und Reader-Integration.
- `capture_filter_blizzard_linux_test.go`: IPv4-/IPv6-Capture für die drei
  TCP-Kandidaten, keine allgemeine Freigabe fremder Ports.
- `native_dpi_retransmission_hotpath_test.go`: Hash-Ring bleibt nach dem
  Ausschluss aller aktiven Detektoren unverändert; Gnutella-Continuation,
  Policy und klassifizierte Flows.
- Go406/RakNet-/DPI-/BPF-Regressionen weiterhin Bestandteil des Testlaufs.

Ein erfolgreicher Go-Build, `go vet` und `scripts/verify-openwrt-package.sh`
prüfen Quell-/Paketkonsistenz. Ein kompletter OpenWrt-SDK-/IPK-Build,
privilegierter Live-Capture und ein CPU-A/B-Test auf dem R7800 sind nicht
Bestandteil dieser lokalen Abnahme. Eine reale Router-CPU-Verbesserung wird
nicht behauptet.
