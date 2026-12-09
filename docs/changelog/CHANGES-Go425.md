# Go425 – History- und Netlink-CPU-Hot-Path

## Ausgangsmessung auf dem D4-Router (Go424)

- TrafficChart-Prozess: **26,17 % eines CPU-Kerns** über 60 Sekunden.
- System-CPU gesamt: **22,60 %** im selben Fenster.
- CPU-Profil: 30,10 Sekunden Dauer, 8,09 Sekunden Samples.
- `pruneFutureHistoryFiles` / `runtimeHistoryRows` / History-Validierung: **2,87 Sekunden kumulativ** (35,48 % des Profils).
- `encoding/json.Unmarshal`: **2,49 Sekunden kumulativ**.
- `net.InterfaceByIndex` / Interface-Tabellenabfrage im Capture-Fingerprint: **1,32 Sekunden kumulativ**.

Die vorherigen Go423/Go424 Prozesswerte (26,73 % bzw. 26,17 %) liegen nahe beieinander. Die Systemlast ist zwischen den Messfenstern verschieden; daraus wird kein belastbarer Router-CPU-Gewinn abgeleitet.

## Änderungen

1. History-Zeilen werden im Normalfall mit einem allocation-light Byte-Parser validiert. Er prüft dieselbe kompakte Feldreihenfolge, uint-Grenzen, Map-/Tuple-Struktur, optionale Device-Labels und Related-Listen. Es werden keine verschachtelten `map[string]json.RawMessage`- und `[][]json.RawMessage`-Strukturen erzeugt.
2. Doppelte JSON-Map-Schlüssel und pathologische Maps werden an den bisherigen `encoding/json`-Kompatibilitätspfad übergeben, damit dessen Last-key-wins-Semantik erhalten bleibt.
3. `historyTimestamp` liest den fest vorangestellten `t`-Wert direkt statt für jede Zeile einen JSON-Struct zu unmarshallen.
4. Beim NETLINK_ROUTE-Adressdump wird die Zuordnung `ifindex -> Interface-Name` einmal aus `/sys/class/net/*/ifindex` aufgebaut. `net.InterfaceByIndex()` ist nur noch ein gecachter Fallback für nicht in sysfs gefundene Indizes, nicht mehr ein Aufruf pro IP-Adresse.
5. Paket-/App-/DNS-/SNI-Erkennungsregeln und die gespeicherte History-Wire-Formatierung wurden nicht geändert.

## Lokaler Mikrobenchmark

Auf dem Build-Host mit einer synthetischen kompakten History-Zeile (120 Apps, 24 Devices, 160 Hosts):

| Validator | Zeit pro Zeile | Allokationen |
|---|---:|---:|
| Go425 Fast-Path | 40,4 µs | 0 allocs/op, 1 B/op |
| bisheriger JSON-Validator | 1,62 ms | 4.644 allocs/op, ca. 292 KB/op |

Das ist ein lokaler Mikrobenchmark, keine Prognose oder Messung auf dem Router.
