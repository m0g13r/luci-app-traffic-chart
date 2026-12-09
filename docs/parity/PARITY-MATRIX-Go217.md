# Paritaetsmatrix Go217 – TC-Resolver Cache-TTL

| Shell-Verhalten | Go217 | Differential-/Regressionstest |
|---|---|---|
| `TC_CACHE_TTL` unset/empty waehlt 60 Sekunden | identischer Default fuer normale Shaper-Topologien | `TestResolutionCacheTTLHonorsShellOverrideAndFallbackPrecedence` |
| gesetzter Integer ueberschreibt den normalen 60s-Wert | Go liest den Environment-Override | `TestTCResolutionCacheHonorsCustomTC_CACHE_TTL` |
| umgebender ASCII-Whitespace | wird wie BusyBox-`test` akzeptiert; Unicode-Whitespace nicht | `TestTCResolveCacheWhitespaceTTLMatchesShippedBusyBoxShell`; TTL-Unit-Test |
| TTL `0` oder negativ | Cache-Hits bleiben aus | BusyBox-Test `TestTCResolveCacheZeroTTLMatchesShippedBusyBoxShell`; TTL-Unit-Test |
| ungueltiger TTL-Text | Shell-Zahlenvergleich misslingt; Go behandelt ihn als Cache-Miss | `TestResolutionCacheTTLHonorsShellOverrideAndFallbackPrecedence` |
| `C_RX_RAW` nicht leer | 10 Sekunden ueberschreiben `TC_CACHE_TTL` | derselbe TTL-Praezedenztest |
| RX-/TX-Topologie leer | 5 Sekunden ueberschreiben vorherige TTL-Werte | derselbe TTL-Praezedenztest |

## Build-/Paketnachweise

Bestanden: BusyBox-Differentialtest fuer TTL 0, produktive 2-Sekunden-Cache-
Regression, TTL-/Fallback-Praezedenztests normal und mit Race Detector, alle
TC-bezogenen Tests, Testkompilierung aller Pakete, `go vet ./...`, `go build
./...`, statische CGO-freie amd64/arm64/armv7/MIPSLE-softfloat-Cross-Builds,
OpenWrt-Layout, Init-Shellsyntax und frisches Install-Staging.

Die vollstaendige `go test ./...`-Laufzeitsuite sowie reale OpenWrt-/NSS-/PPE-
Hardwareabnahme bleiben offen. Details: `CHANGES-Go217.md`.
