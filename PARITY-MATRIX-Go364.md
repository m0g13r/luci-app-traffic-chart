# Go364 – Portierungs- und Abnahmestand

| Funktion | Go364-Stand | Grenze |
|---|---|---|
| SCTP-Grundpfad | SCTP bleibt ein IP-Protokollpfad ohne TCP-/UDP-Flowbudget; Chunk-Typ, Länge und Padding werden für App-Erkennung geprüft | Keine SCTP-Association-State-Machine, keine CRC32c-Prüfung |
| Diameter über SCTP | Vollständiger DATA-Chunk mit B/E-Flags, PPID 46, Diameter v1-Header und passender 24-Bit-Länge wird als Diameter erkannt | Kein SCTP-Nachrichten-Reassembly über mehrere DATA-Chunks |
| DTLS/Diameter über SCTP | PPID 47 wird explizit nicht durch den Klartext-Diameter-Parser geschickt | Keine DTLS/SCTP-Entschlüsselung oder DTLS-Metadaten |
| `dpi.map` | Netify-ID 237 und nDPI-Detector-ID 237 werden für SCTP-Tuples bidirektional publiziert | Bestehendes `dpi.map`-Schema ohne SCTP-spezifische PPID-Felder |
| Negativabgrenzung | Fragmentierte DATA-Chunks, unbekannte PPIDs, fehlerhafte Chunk-/Padding-Längen und unpassende Diameter-Längen werden nicht als Diameter klassifiziert | Unbekannte SCTP-Chunk-Typen werden nur generisch längengeprüft |
| Verifikation | Gezielte Go364-Tests und Paket-Testkompilierung | Vollsuite mit echter LibInjection-Abhängigkeit, echter OpenWrt-SDK-/IPK-Build und Hardware-Abnahme offen |
| Vollständige nDPI-/Netify-Parität | Weiterhin nicht erreicht | SCTP-Association-Reassembly, weitere SCTP-Anwendungsdissektoren, weitere nDPI-Dissektoren sowie Netify-Agent-/Plugin-Parität offen |
