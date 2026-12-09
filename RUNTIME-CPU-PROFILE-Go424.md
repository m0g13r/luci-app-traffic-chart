# Go424 – CPU-Profilbefund und Optimierung

## Router-Profil Go423

Profilfenster: 30 Sekunden; Samples: 4,71 Sekunden (15,70 %). Die CPU-Zeit im Profil konzentrierte sich nicht mehr auf `dnsObserver.loadExisting()`, sondern auf Capture-Topology-Polling, DNS-Flush-Verwaltung und Runtime-GC.

Wichtige kumulative Ketten:

- `captureStateFingerprint` → `captureIPAddresses` / Interface-Netlink-Abfragen;
- `dnsObserver.flush` → `ensureEntryOrder`;
- `dnsObserver.flushOld` / `retainedEntries`;
- `runtime.scanobject`, `runtime.mallocgc`, `runtime.growslice`.

Die 0,88 Sekunden in `internal/runtime/syscall.Syscall6` und 0,64 Sekunden kumuliert in `syscall.Recvfrom` sind Profil-Samples im Syscall-Pfad; sie allein beweisen nicht, dass die Kernelzeit vermeidbar ist. Eine neue Messung ist nötig, um den Rest-Hot-Path neu zu gewichten.

## Go424-Änderungen

- Netlink-/Routen-/Interface-Fingerprint alle 10 Sekunden; Interface-Adressen werden innerhalb eines Fingerprints in einem gemeinsamen Dump gelesen;
- `dns.map` dirty-gesteuert mit 2-Sekunden-Minimum;
- Expiry-Sweep alle 5 Sekunden;
- `dns.old`-60-Sekunden-Gate vor vollständigem Map-Walk;
- O(1)-Fast-Path für bereits konsistente AWK-Einfügereihenfolge.

## Erwartete Wirkung und Grenzen

Die Änderungen zielen auf wiederholte Verwaltungsarbeiten und unnötige Allokationen. Das Profil enthält nur 4,71 Sekunden Samples und der zuvor gemessene Prozessverbrauch (26,73 % eines Kerns) stammt aus einem anderen 60-Sekunden-Fenster. Daraus kann kein exakter CPU-Gewinn berechnet werden. Den tatsächlichen Gewinn müssen eine erneute 60-Sekunden-Messung und ein neues 30-Sekunden-Profil auf demselben Router bestätigen.
