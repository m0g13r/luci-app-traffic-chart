# Paritaetsmatrix Go312 – DNS/TCP SYN+Payload und parallele Flows

| Bereich | Status | Nachweis / Grenze |
|---|---|---|
| Zwei parallele DNS/TCP-5-Tupel | Verifiziert | Zwei Clients mit getrennten Source-Ports werden paketweise ineinander verschachtelt. |
| SYN+Payload | Verifiziert | DNS-Laenge und Nachricht beginnen direkt im SYN-Segment. |
| SYN+Payload-Retransmission | Verifiziert | Identische Wiederholung darf vorhandene Bytes und Reorder-Puffer nicht zuruecksetzen oder doppelt ausgeben. |
| Out-of-Order waehrend parallelem Flow | Verifiziert | Letztes Frame-Drittel vor dem mittleren Drittel; zweiter Flow wird zwischenzeitlich abgeschlossen. |
| Gegenrichtung (DNS-Antwort) | Verifiziert | Reverse-Tupel erhalten eigene Richtungs-Streams. |
| IPv4 und IPv6 | Verifiziert | Derselbe BusyBox-gegen-Go-Differentialtest wird fuer beide IP-Versionen ausgefuehrt. |
| Resultierende `dns.map`-Zeilen | Verifiziert | Native Ausgabe muss mit dem unveraenderten BusyBox-Parser uebereinstimmen. |
| Live-Capture, TCP Fast Open gegen Kernel, Paketverlust | Offen | Synthetische Pakete belegen keine Hardware-/Kernelintegration. |

## Verifikation Go312

Die Ergebnisse werden nach den tatsaechlich ausgefuehrten Tests in `CHANGES-Go312.md`
aufgefuehrt. Vollstaendige Test-Suite, 11-Architektur-Cross-Build-Matrix,
echter SDK/IPK-Build und Hardwaretests bleiben getrennte Gates.
