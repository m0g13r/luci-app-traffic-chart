# Paritätsmatrix Go326 – generische XMPP- und DCE/RPC-Dissektoren

| Funktion | Go326-Stand | Grenze / Nachweis |
|---|---|---|
| XMPP/Jabber XML-Stream-Muster | Portiert | nDPI 4.14-Paketmuster, TCP-Payload-basiert |
| XMPP Presence-/IQ-/Stream-Ende | Portiert | Namespace-Prüfungen; kein Port-only guess |
| Legacy Jabber SSL framing | Teilweise | nDPI packet-counter Schwelle; keine sonstige SSL-Heuristik |
| Truphone als Jabber-Unterprotokoll | Offen | nDPI-Unterprotokoll-Verfeinerung nicht portiert |
| XMPP TCP-Segment-Reassembly | Offen | Einzel-Payload-Check |
| DCE/RPC verbindungsorientiertes TCP | Portiert | Version, packet type, Fragmentlänge |
| DCE/RPC verbindungsloses UDP | Portiert | Header-/Flag-/Endian-/Float- und Fragmentlängenchecks |
| DCE/RPC Fragment-Reassembly | Offen | vollständige relevante PDU muss im aktuellen Transport-Payload liegen |
| Netify XMPP ID -> nDPI Jabber | Portiert | Netify 67 -> nDPI 67 |
| Netify RPC ID -> nDPI DCERPC | Portiert | Netify 127 -> nDPI 370 |
| UCI/Environment Protokollfilter | Portiert | `XMPP=...` und `RPC=...` über nDPI Detector-IDs |
| CGO-Abhängigkeit | Keine neue | Native Go-Implementierung, kein Link gegen `libndpi` |
| Vollständige nDPI-/Netify-Parität | Offen | weiterer großer Portierungsumfang |
| Verifikation | Fokussiert | gezielte Regressionen, Testkompilierung, Build und Vet; Vollsuite nicht bestätigt |
| OpenWrt | Unverändert | kein echter SDK-/IPK- oder Routertest |
