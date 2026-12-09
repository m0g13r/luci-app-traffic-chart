# Traffic Chart Go backend – Go461 / Paket 1.2.1-r16

## Jahres-History: Kandidaten und kalenderzeitbasierte Retention

Go457 speichert in `history_1d.json` alle Identitäten des separat begrenzten
Tages-Akkumulators (bis zu 1.024 Apps, Geräte und Ziele je Bucket). Die
Jahresansicht bildet daraus weiterhin global Top 24. Vorhandene `(other)`-
Summen bleiben erhalten, weil ihre ursprünglichen Namen nicht mehr vorliegen.

Go460 wendet die lokale Kalender-Retention auch auf Persistence-Attach und Archiv-Merge an; Teil-Buckets gehen beim Wiederherstellen nicht wieder auf eine 400-Zeilen-Grenze verloren.

Go461 ergänzt für ältere Tages-Buckets ohne Host-Overflow-Zeile die positive Differenz zwischen Bucket-Gesamtzählern und gespeicherten Host-Zeilen als synthetisches `(other)` in der Jahresansicht. Bereits gespeicherte Host-Namen werden nicht erfunden; die fehlende Menge wird aber nicht länger aus dem Chart ausgelassen.
Teil-Tages-Buckets nach sauberen Stopps bleiben mit ihren ursprünglichen
Zeitstempeln getrennt, damit Chart-Lücken und Zeitverteilung korrekt bleiben.
Unabhängig von der Kalender-Retention begrenzen 9.999 geschlossene Buckets und 32 MiB (plus höchstens ein offener Snapshot in der RPC-Antwort) die
Runtime-Datei. Wird eine dieser Sicherheitsgrenzen erreicht, können ältere
Daten vor Ablauf der eingestellten Kalendertage entfallen.

Die LuCI-Jahresansicht lädt bis zu 10.000 Buckets. Die wählbaren Kurzzeit-
Top-K-Stufen 10/12/16/24 und die Grenzen der 5-Minuten- und Stunden-Buckets
bleiben unverändert.

Paketversion: `1.2.1-r16`.

Details: `CHANGES-Go457.md`, `CHANGES-Go458.md`, `CHANGES-Go459.md`,
`CHANGES-Go460.md` und `CHANGES-Go461.md`.

OpenWrt runtime dependencies and supported architecture details are documented
in `openwrt/DEPENDENCIES.md` and `openwrt/TARGETS.md`.
