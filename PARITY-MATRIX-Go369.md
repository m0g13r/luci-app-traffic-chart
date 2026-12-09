# Go369 – HTTP/2 prior-knowledge parity

| Bereich | Go369 | Grenze |
|---|---|---|
| nDPI 4.14 Signatur | Vollständiges 24-Byte-Client-Preface `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n` am Anfang eines TCP-Payloads | Kein Frame-/SETTINGS-Parser |
| Portauswahl | Kein Dienstport-Gate | TCP muss als IP-Protokoll erkannt sein |
| HTTP/1-Abgrenzung | HTTP/2-Preface wird nicht mehr von `isHTTPMessage`/HTTP/1-Prefix akzeptiert | Kein HTTP/2-HTTP-Header-Decoding |
| Netify-Protokoll | HTTP/2 Protocol-ID 326, Master-ID 326 | Agent-/Plugin-Ereignis-Parität nicht vollständig |
| nDPI-Detector | HTTP2 Detector-ID 349 | Kein vollständiger nDPI Detection API-Port |
| Policy | Name `HTTP/2` und numerischer Netify-ID-Selector reverse-mappen auf Detector 349 | Nur in dieser Go-Adapter-Policy registrierte Detectoren |
| HTTP-Flow-Übergang | Bereits klassifiziertes HTTP kann beim vollständigen Klartext-Preface auf HTTP/2 wechseln | Nur sichtbarer Klartext-Prior-Preface |
| Reassembly | Keine | Über TCP-Segmente aufgeteilte Prefaces werden wie im nDPI-4.14-Paketcheck nicht zusammengesetzt |
| Verifikation | Gezielte Tests mit temporärem API-Stub für externes SQLi-Modul bestanden | Kein echter LibInjection-Integrationslauf; kein realer SDK/IPK-/Routertest |
| OpenWrt | 24.10 bleibt Mindestziel; Go-1.22-Modulvorgabe unverändert | Hardware-/NSS-Abnahme offen |

Referenzen: nDPI 4.14 [`http2.c`](https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/http2.c); Netify Protocol Catalog (`HTTP/2`, ID 326): https://www.netify.ai/documentation/agent/protocols/catalog.
