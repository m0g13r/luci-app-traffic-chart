# Go443 – Poll-Allokationen im Aggregator weiter gesenkt

Aufbauend auf Go442 (enthält bereits den Adress-Text-Cache und die Batch-Host-GC).
Verbleibende Allokationen im Poll-Pfad stammen aus vier Stellen, die den Cache
umgingen oder bei unverändertem Text neu bauten:

- `hostIdentityAddrKey` und `canonicalDNSIP`: nutzen jetzt `addrString()` statt `ip.String()`.
- `historySafeText`: gibt den Eingabestring zurück, wenn nichts zu ersetzen ist
  (kein `\`, `"`, Steuerzeichen, 0x7f, ungültiges UTF-8).
- `appKey`: gibt den Eingabestring zurück, wenn er bereits nur aus `[a-z0-9]` besteht.

Alle Ausgaben sind byte-identisch; `TestTextFastPathsMatchReference` vergleicht
200.000 Zufallsstrings (inkl. Kelvin-Zeichen U+212A, ungültiges UTF-8, U+FFFD)
mit den alten Implementierungen.

## Messung (`BenchmarkAggregatorPoll`, linux/amd64, synthetisch, kein Router)

| Szenario | allocs/op Go442 → Go443 | B/op Go442 → Go443 |
|---|---:|---:|
| 500 Flows, untätig | ca. 8.300 → 4.319 | ca. 361 → 297 KB |
| 500 Flows, 10 % aktiv | 8.930 → 4.631 | 386 → 319 KB |
| 2000 Flows, 10 % aktiv | ca. 33.000 → 18.299 | – → 1,10 MB |

Laufzeiten auf der gemeinsam genutzten Mess-VM schwanken um ±30 %; belastbar
ist die Allokationsreduktion. Keine Router-Messung.

## Tests

Gesamtsuite mit BusyBox 1.36.1: 14 Fehlschläge, alle auch im unveränderten
Go442 (13× Domain-Downloader/rDNS-Shell-Parität, 1× `TestRPCResetHistoryEndToEnd…`
24-s-Timeout-Fall; Sandbox-Umgebung). Es gibt keine neuen Fehlschläge.
