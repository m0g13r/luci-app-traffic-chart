# Upstream-Abgleich nDPI 6.0 / Netify Agent v5 – Go416

Stand: 4. Dezember 2026.

## nDPI 6.0

Das aktuelle nDPI-Changelog nennt in 6.0 unter anderem SlowDoS/SlowDoS 3WH/Slowloris, JSON, MessagePack, GitHub Copilot/Packages/Actions, YouTube Kids, SBE, Iris, libp2p, NetMotion, Proton-Dienste, Yggdrasil, Nebula, Discord Audio-/Video-Calls und Free Fire. Go416 setzt einige davon in eigenständigen Go-Prüfern um und fügt die SlowDoS-Zeitregeln hinzu. Das ist eine Auswahl, keine vollständige Portierung.

| Upstream | Go416 |
|---|---|
| Slow TCP 3-Way Handshake | Zeitpunkte je Flow; Verzögerung >1,5 s für SYN→SYN/ACK bzw. SYN/ACK→ACK |
| Slowloris | HTTP-Methode + kompletter Handshake + keine Antwort + >3 s |
| Discord Calls | UDP Discovery-Magic und Request/Response-Zustand; verifizierte Netify-Protokoll-/App-Metadaten |
| Free Fire | UDP-Port-/Payloadmarker sowie TCP-Setup-/Payloadsignaturen, begrenzte Paketanzahl und Wiederholungsfilter |
| Discord / GitHub SNI | verifizierter, begrenzter Suffixauszug |
| neue nDPI JA4-/TLS-Fingerprint-Engine | nicht portiert |
| vollständige nDPI Risk Engine | nicht portiert; Go416 ergänzt nur SlowDoS-Bit und dessen Teilregeln |
| dynamisch ladbare externe Dissectoren | nicht portiert |

Die SlowDoS-Erkennung ist an die veröffentlichten nDPI-6.0-Verhaltensregeln angelehnt. Die Umsetzung nutzt die lokalen Flow-Zeitstempel und die existierende HTTP-Parser-Metadatenlage; sie ersetzt nicht alle nDPI-Innenzustände, Erfassungsdetails oder Risiken.

## Netify-Zuordnungen

Verifiziert aus dem Netify-Protokollkatalog:

- Discord Call Protocol: **448** (`messaging`).
- Discord application: **10287**, `netify.discord`, Category Messaging.
- Free Fire application: **12213**, `netify.free-fire`, Category Games.

Für Free Fire wurde kein verifizierter Netify-Protokollwert gefunden. Für den neuen nDPI `NDPI_SLOW_DOS`-Risikotyp wurde ebenfalls keine passende Netify-v5-Risk-ID bestätigt. Beide werden nicht mit erfundenen IDs belegt. Der Flow behält die native nDPI-kompatible Risk-Bitposition; Netify app/protocol attributes bleiben entsprechend dem verifizierten Bestand getrennt.

Netify Agent v5 bleibt eine eigenständige Zielarchitektur mit kompilierten Protokollen und dynamischen App-Signaturen. Die vorhandene Go-Soft-Dissector-Auswertung führt ein getestetes Teilset von `nsd`-Ausdrücken aus, beweist aber keine vollständige v5-Datei-/Operatorparität.

## Fazit

Go416 verbessert die ausgewählte nDPI-6.0-Parität und ergänzt verifizierte Netify-IDs, soweit dokumentiert. Vollständige nDPI-6.0-/Netify-v5-Parität, echter v5-Signaturdatensatztest, Live-Capture und vollständige Testsuite bleiben offen.

## Quellen

- nDPI 6.0 Changelog / Release: https://github.com/ntop/nDPI/blob/dev/CHANGELOG.md ; https://github.com/ntop/ndpi/releases
- nDPI 6.0 Free Fire implementation: https://github.com/ntop/nDPI/blob/dev/src/lib/protocols/freefire.c
- nDPI 6.0 native TCP/HTTP risk logic: https://github.com/ntop/nDPI/blob/dev/src/lib/ndpi_main.c
- Netify Discord Call protocol: https://www.netify.ai/documentation/agent/protocols/catalog/discord-call
- Netify Discord application: https://www.netify.ai/documentation/agent/applications/catalog/discord
- Netify Free Fire application: https://www.netify.ai/documentation/agent/applications/catalog/free-fire
