# Go430 – unnötige Netify-/DPI-Felder aus dem TrafficChart-Flow-JSON entfernen

## Ausgangslage

Die Go429-`FlowRow`-Struktur für `top_flows` enthielt neben den eigentlichen
TrafficChart-Anzeigedaten weitere 26 Felder für DPI-Protokoll-IDs, SSH-,
Kerberos-, FastCGI-, Munin-, Collectd- und GTP-Metadaten sowie Kategorien.
Die beiden TrafficChart-Clients (`openwrt/traffic_chart.js` und
`traffic-chart_original/traffic_chart.js`) lesen für die Live-Flow-Tabelle
und den CSV-Export nur Gerät, IP, App, Host/Ziel, Zielalarm, Port,
Transportprotokoll, Raten und Bytezahl.

## Änderungen

- `FlowRow` enthält jetzt nur noch die elf vom TrafficChart-UI benötigten
  JSON-Felder.
- Die redundanten Netify-/DPI-Felder und `Category` wurden aus dem
  `top_flows`-JSON entfernt.
- Die DPI-/Kategorie-Auflösung wurde aus dem normalen Aggregationspfad für
  `top_flows` entfernt. Sie wird nicht mehr für jeden aktiven Flow ausgeführt,
  nur um Felder zu füllen, die der TrafficChart-Client nicht liest.
- Die zwei doppelten `FlowRow`-Initialisierungen wurden in
  `newTrafficChartFlowRow` zusammengeführt.
- `flowCategoryMetadataIfPresent` entfällt, weil es ausschließlich für das
  entfernte `FlowRow.Category`-Feld genutzt wurde.
- Die FlowRow-Regression prüft das kompakte TrafficChart-Schema und schützt
  gegen ein versehentliches Wiederauftauchen der entfernten Felder.

## Bewusst erhalten

- Native DPI-/App-/Protokollerkennung und `dpi.map` bleiben unverändert.
- SSH-HASSH-/Host-Key-, Kerberos-, FastCGI-, Munin-, Collectd- und GTP-Daten
  bleiben in ihren Erkennungs-/Persistenzpfaden bestehen.
- `flowNativeDPIFieldsForFlow` bleibt für die optionale Netify-Event-Ausgabe
  verfügbar.
- `NetifyFlowEvent` behält SSL-/SSH-/GTP- und Kategorie-Metadaten.
- Netify-Soft-Dissector, App-Signaturen, Address Groups und Kategorien bleiben
  aktiv.
- TrafficChart-Live-Tabelle und CSV-Export behalten ihre verwendeten Felder.

## Kompatibilitätshinweis

Die JSON-Form von `top_flows` verliert optionale, vom TrafficChart-Frontend
nicht konsumierte Zusatzfelder. Externe Clients, die diese undokumentierten
Felder genutzt haben, müssen die optionale Netify-Event-Schnittstelle nutzen.
Es wurden weder DPI-Protokolle noch persistierte Datenformate geändert.

## Größen-/Leistungswirkung

`FlowRow` wurde von 37 auf 11 Felder reduziert. Zusätzlich entfällt der
per-Flow-DPI-/Kategorie-Lookup nur für die Flow-UI-Zeile. Ein konkreter
Binary-Größen-, Speicher- oder CPU-Gewinn wird erst nach Messung behauptet.
