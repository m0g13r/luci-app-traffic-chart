# Go452 – Shaper-Drops zuverlässig in der History erhalten

Paketversion: `1.2.1-r7`.

## Änderungen

- Drop-, ECN- und Backlog-Zähler werden in `TCCollector.Sample()` unabhängig validiert und summiert. Ein vorhandener kumulativer Drop-Zähler geht nicht mehr verloren, nur weil ein NSS-/Vendor-qdisc in derselben Abfrage keine ECN- oder Backlog-Statistik liefert.
- Backlog wird nur ausgegeben, wenn sowohl Byte- als auch Paketwert für alle betreffenden qdisc-Geräte verfügbar sind; dadurch wird kein nil-Paketwert dereferenziert.
- History-RX-/TX-Deltas werden weiterhin unabhängig aus den kumulativen qdisc-Drop-Zählern berechnet und in den 5-Minuten-, Stunden- und Tages-Buckets gespeichert.
- Die History-Statistik blendet gespeicherte Shaper-Drops/ECN/Backlog nicht mehr aus, nur weil der aktuelle Live-Shaper inzwischen verschwunden oder gewechselt ist.
- Regressionstest deckt Collector → zwei kumulative qdisc-Samples → Drop-Deltas → `history.json` → History-RPC ab, wenn Drops vorhanden sind, aber ECN und Backlog fehlen.

Die History-Grenzen bleiben bei Top 10 / 12 / 16 / 24 für 24h / Woche / Monat / Jahr; die dazugehörigen Backend-Kandidatenpuffer aus Go449 bleiben erhalten.

## Prüfumfang

Gezielte Go-Regressionstests, Go-Paketkompilierung, `go vet`, LuCI-History-Prüfung sowie OpenWrt-Paket-/SDK-Prüfungen. Kein Test auf einem realen NSS-Router wurde in dieser Umgebung ausgeführt.
