# Go431 – nicht benötigte DPI-Anwendungsmetadaten entfernen

Go431 setzt die Quellcodebereinigung aus Go429 und Go430 fort. Entfernt werden
spezielle Identitäts-/Detailmetadaten, die TrafficChart weder für App-/Protokoll-
erkennung noch für Flow-Anzeige, CSV oder Netify-Flow-Events verwendet:

- Kerberos: Realm-/Domain-, Hostname- und Username-Auswertung sowie der dafür
  reservierte zusätzliche Paket-/Callback-Zustand.
- FastCGI: PARAMS-Auswertung und daraus extrahierte URL-, Host-, Accept-,
  User-Agent-, Server- und Method-Felder.
- Munin: Hostname-Extraktion aus dem Munin-Banner.
- Collectd: Hostname- und Username-Extraktion aus Klartext- und verschlüsselten
  Paketvarianten.

Die Erkennung der Anwendungen Kerberos, FastCGI, Munin und Collectd bleibt
bestehen. Die Bereinigung entfernt nicht die Paketklassifizierung oder die
Netify-Protokollzuordnung. Ebenso bleiben DNS-Namen, TLS-SNI/JA3/JA4/ALPN,
SSH-HASSH/Host-Key-Fingerprints, GTP und der optionale Netify-Event-Export
unverändert erhalten.

Die entfernten Felder wurden aus `nativeDPIEntry`, dem temporären DPI-Flow-State
und den für die Aggregation veröffentlichten DPI-Feldern entfernt. Neue
`dpi.map`-Zeilen persistieren diese Zusatzmetadaten nicht mehr. Der Parser bleibt
für ältere Go429-Metadatenlayouts sowie die Go428-Variante mit Risk-Spalte
kompatibel: Er akzeptiert die bisherigen Zeilenformen, verwirft die nicht mehr
benötigten Zusatzwerte und lädt weiterhin die grundlegende Flow-/App-/Protokoll-
Zuordnung.

Go430 bleibt enthalten: `top_flows` serialisiert nur die elf Felder, die
TrafficCharts Live-Flow-Tabelle und CSV-Ausgabe verwenden. Die DPI-Metadaten-
zuordnung wird nicht mehr für jeden `top_flows`-Eintrag aufgelöst.

## Prüfungen

Die Go431-Abnahme und die Grenzen stehen in `ABNAHME-Go431.md`. Insbesondere
wurde keine vollständige Testsuite, kein echter OpenWrt-SDK/IPK-Build und kein
Router-Live-Test behauptet.
