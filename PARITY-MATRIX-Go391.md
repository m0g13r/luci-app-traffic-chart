## Go391 – exakte awk-`int()`-Semantik auf 32-Bit

| Bereich | Go391-Portierung | Grenze |
|---|---|---|
| `int()`-Konvertierung | `busyBoxAWKInt` → `int64`, exakt wie BusyBox 1.36.1 `(long long)` | Nur awk-`int()`; andere Zahlpfade unverändert |
| Ablage in `int` | Sättigung per `clampInt64ToInt` nur bei Ringgrößen/Zählern/Caps | Zähler ≥ 2^31 praktisch nicht erreichbar |
| Tests | Fünf zuvor auf 32-Bit übersprungene Paritätstests laufen auf `GOARCH=386` | Keine echte 32-Bit-Hardware |

Details: `CHANGES-Go391.md`.
