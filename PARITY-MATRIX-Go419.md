# DPI-/Build-Paritätsmatrix Go419

| Bereich | Ergebnis | Grenze |
|---|---|---|
| `NDPI_NON_PQC_FLOW` | TLS-1.3-Key-Share-Gruppe wird aus sichtbarem ServerHello gelesen | TCP/TLS; keine vollständige nDPI-Implementierung |
| Client-/Server-Bezug | ClientHello muss zuvor demselben Flow zugeordnet sein | Server-only-Traces bleiben unklassifiziert |
| Klassische Key-Exchange-Gruppen | Klassische Gruppen (z. B. X25519 `0x001D`) setzen das nDPI-Risiko | Keine Ableitung allein aus der ClientHello-Angebotsliste |
| PQ-Hybridgruppen | SecP256r1MLKEM768 `0x11EB`, X25519MLKEM768 `0x11EC`, SecP384r1MLKEM1024 `0x11ED` bleiben ohne NON-PQC-Risiko | Erfasst die in RFC 10024 standardisierten drei Gruppen |
| HelloRetryRequest | Erkennung über den RFC-8446-ServerHello-Random; HRR lässt Extra-Packet-Prüfung offen | Ein vollständiger späterer ServerHello muss beobachtet werden |
| TLS-Version / Key-Share | Nur TLS 1.3 mit strukturell vollständiger Key-Share kann klassifiziert werden | TLS 1.2, PSK-only ohne Key-Share und fehlerhafte Extension bleiben offen |
| Flow-Veröffentlichung | Risiko wird auf beiden TLS-Tupelrichtungen ausgegeben | Keine Netify-Risk-ID ergänzt, solange sie nicht belegt ist |
| nDPI-Version | Semantik aus aktuellem nDPI-Dev dokumentiert | `NON_PQC_FLOW` ist nicht Bestandteil des veröffentlichten nDPI-6.0-Tags |

## Regressionen

- klassische X25519-Gruppe wird als NON-PQC markiert
- alle drei RFC-10024-ML-KEM-Hybridgruppen bleiben ohne NON-PQC-Risiko
- TLS 1.2, fehlendes ClientHello, fehlende/fehlerhafte Key-Share und HRR allein setzen kein Risiko
- HRR beendet die TLS-Extra-Packet-Prüfung nicht vorzeitig
- Parser- und Flow-Integration prüfen die bidirektionale Flow-Map

## Übergreifende Release-Grenzen

Die bisher dokumentierten Go418-Capture-Defaults bleiben unverändert. OpenWrt-SDK/IPK, Router-Live-Capture, Hardware-/NSS-Abnahme und ein vollständiger Netify-v5-Signaturdatensatztest sind nicht Teil dieses Releases.
