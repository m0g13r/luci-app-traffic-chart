# Go179 – QUIC-SNI-Fallback gegen den ausgelieferten Aggregator

Go179 erweitert die externe Differentialabdeckung fuer den SNI-Resolver des
Aggregators. Die vier neuen BusyBox-End-to-End-Faelle vergleichen nach jedem
Poll `apps`, `devices`, `hosts` samt `top` und Flow-Anzahlen mit dem
unveraenderten `trafficchart-agg`.

Abgedeckt sind:

- UDP/443-QUIC uebernimmt einen eindeutigen TCP-SNI-Namen desselben
  Client-/Server-Paars, auch wenn der TCP- und UDP-Flow unterschiedliche
  ephemere Clientports verwenden. Damit wird der SNI-Paarfallback und nicht
  bloss ein exakter 4-Tuple-Treffer geprueft.
- Ein client-scoped DNS-Hostname bleibt fuer QUIC staerker als eine
  SNI-Paarbeobachtung; der SNI-Fallback darf den DNS-Namen nicht ueberschreiben.
- Bei WAN-initiiertem DNAT verwendet der globale SNI-IP-Fallback auch fuer
  UDP/443 den von `classify()` gelieferten `rawrem`-Schluessel. Die
  SNI-Beobachtung stammt absichtlich von einem anderen LAN-Client, sodass nur
  `DNS_ANY_CLIENT=1` plus der globale IP-Fallback den Flow benennen kann.
- Mehrere verschiedene SNI-Namen fuer dieselbe globale Server-IP bleiben
  mehrdeutig und benennen den Inbound-QUIC-Flow nicht.

Die vier neuen Faelle bestehen gegen BusyBox `sh`/`awk` und den unveraenderten
AWK-Aggregator. In diesem Schritt war keine Aenderung an der produktiven
Resolverlogik erforderlich: Die vorhandene Go-Implementierung entsprach in
diesen zusaetzlichen QUIC-/NAT-Faellen bereits dem Original.

## Verifikation

- `TestAggregatorSeedQUICSNIFallbacksMatchShippedTrafficchartAggUnderBusyBox`:
  bestanden, alle vier End-to-End-Differentialfaelle.
- DNS-Seed-Differential: bestanden, vier Seeds.
- SNI/DNS-Prioritaets-Differential: bestanden, vier Seeds.
- Inbound-SNI-Differential: bestanden, alle vier Faelle.
- ATTR-Differential: bestanden, sieben Varianten; DNS-/Attribution-Scope:
  bestanden, drei Varianten.
- Basis-Aggregator-Totals: bestanden, drei Seeds; Proxy-Warm-up-Differential:
  bestanden.
- IPv6-Totals: bestanden, vier Seeds; mehrdeutige IID-Zuordnung: bestanden,
  drei Seeds; IPv4-mapped-IPv6: bestanden, drei Seeds.
- Kombinierte Sammellaeufe mehrerer Aggregator-Seed-Tests sowie der breite
  SNI-Testfilter wurden in dieser Umgebung nicht vollstaendig abgeschlossen;
  sie werden nicht als bestanden ausgewiesen.

Go179 erweitert die deterministische QUIC-/SNI-/NAT-Referenzabdeckung. Es ist
keine Gesamtabnahme der vollstaendigen funktionalen 1:1-Paritaet und keine
reale OpenWrt-/NSS-/PPE-Hardwarevalidierung.
