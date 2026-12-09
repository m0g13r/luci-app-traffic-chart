# Go363 – Portierungs- und Abnahmestand

| Funktion | Go363-Stand | Grenze |
|---|---|---|
| XMPP/Jabber TCP | Segmentierte XML-Stream-Header werden über den bestehenden begrenzten TCP-Reassembler zusammengeführt | Nur erkannte XML-Stream-Präfixe; kein allgemeiner beliebiger TCP-Parser |
| DCE/RPC TCP | Einzelne v5-PDU kann segmentübergreifend aus zusammenhängenden TCP-Segmenten zusammengesetzt werden | Keine Reassembly einer RPC-Nachricht über mehrere DCE/RPC-PDUs/Fragmente; nur vollständige PDU-Längenprüfung |
| Truphone-Unterprotokoll | `im.truphone.com` wird auch über Segmentgrenzen im abgeschlossenen Stream-Header erkannt | Sichtbarer Klartext-XML-Stream; kein TLS-Entschlüsseln oder allgemeines XMPP-Session-Tracking |
| SSH Host-Key | KEXDH- und GEX-Reply werden auf RFC-4251-Strings geprüft; Host-Key-Typ, SHA-256-Fingerprint und Signaturalgorithmus werden exportiert | Nur sichtbarer Server-Key-Exchange-Reply vor Verschlüsselungsstart; keine Zertifikatsprüfung, keine Host-Key-Vertrauensbewertung und kein Session-Decrypt |
| `dpi.map` / Flow JSON | Bidirektionale SSH-Host-Key-Felder; bestehende SSH-Zeilen bleiben lesbar | Kein Export privaten Schlüsselmaterials; kein vollständiger nDPI-Metadatensatz |
| Capture-MAC-Map | `capture_mac.map` wird validiert geladen, bei mtime-Wechsel neu geladen und bei Löschung geleert | Abhängig vom nativen Capture-Reader und dessen TTL; keine systemweite Neighbor-Table-Replikation |
| Netify Local Socket | Optionale Unix-Socket-Integration mit Flow-/Purge-/Status-Events; Flow-Snapshot und Purge-Zeitpunkt werden verwaltet | Nicht vollständige Netify-Agent-v5.2-Plugin-/Control-API-Parität |
| Purge-Lifecycle | Purges enthalten LastSeen und werden bei verdächtig kurzen Conntrack-Dumps zurückgehalten | Keine Netlink-Echtzeit-Lifecycle-Events; Poll-basierte Semantik |
| Verifikation | Gezielte Tests bestanden; alle Pakete/Test-Binaries testkompiliert | Vollsuite und echter OpenWrt-SDK-/IPK-Build wegen fehlendem Modulzugriff nicht bestätigt |
| SQLi-LibInjection | v0.2.2 bleibt für Go-1.22-Kompatibilität gepinnt | Sicherheitsblocker AIKIDO-2026-10324; Fix ab v0.3.0 erfordert Go 1.24.6+ |
| Vollständige nDPI-/Netify-Parität | Nicht erreicht | DCE/RPC-Mehrfragment-/Mehr-PDU-Reassembly, SCTP, weitere Dissectoren, Agent-/Plugin-API, Risk-/Credential-Metadaten und weitere Flow-Felder offen |
