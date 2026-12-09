# Go432 – redundante Netify-Soft-Dissector-Zustände entfernen

Go432 setzt die Bereinigung auf Basis von Go431 fort. Diese Runde entfernt
keine Soft-Dissector-Funktion und keine Netify-Signaturart. Sie reduziert nur
redundante Laufzeitdatenhaltung:

- `netifyApplicationSignatures` hält die beim Laden gezählten App-/Domain-/Netzwerk-/Transform-/Soft-Dissector-Statistiken nicht mehr dauerhaft. Der Parser zählt sie weiterhin lokal, gibt sie wie zuvor für Parserdiagnostik und Tests zurück und prüft weiterhin, dass mindestens ein gültiger App-Eintrag vorhanden ist.
- `netifyApplicationSignatureStore` speichert keine zweite Kopie dieser Parserstatistiken mehr.
- `netifySoftDissectorContext.NetworkCategory` entfällt als abgeleiteter Cache. Die bloße Präsenz des generischen Feldes `network_category` wird direkt aus Source- und Destination-Network-Category berechnet. Textvergleiche und ID-Vergleiche verwenden bereits diese beiden Endpunktfelder; ihre Semantik bleibt unverändert.

Eine neue Regression stellt sicher, dass `network_category` auch dann vorhanden
ist, wenn ausschließlich die Zieladresse einer Kategorie zugeordnet ist. Die
negierte Prüfung `!network_category` bleibt für denselben Fall falsch.

## Bewusst erhalten

Der dynamische Netify-Soft-Dissector bleibt vollständig aktiv. Insbesondere
bleiben erhalten:

- das `nsd`-Recordformat und die Base64-Dekodierung der Kriterienausdrücke;
- die Regelreihenfolge und First-Match-Semantik;
- Application-/Protocol-ID- und Namenskriterien;
- Source-/Destination- sowie Local-/Other-IP-, MAC- und Port-Kriterien;
- DNS-/Hostname-, TLS-/SNI-/JA4-/ALPN-/Version-/Cipher-/ECH-Kriterien;
- IP-NAT, IP-Protokoll/-Version, Fwmark, Origin, Tunneltyp und Other-Type;
- Application-, Protocol-, Domain- und Network-Kategorien;
- Netify-Adressgruppen und Protokoll-ID-Overrides.

Auch der Signaturdatei-Reload, die atomare Generationsumschaltung, Domain-/IP-
Signaturen, `dpi.map` und der optionale Netify-Event-Socket bleiben unverändert.

Go432 ändert weder ein persistiertes Datenformat noch die OpenWrt-Konfiguration.
