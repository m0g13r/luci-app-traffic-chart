# Go245 – Verifikationsmatrix

| Bereich | Ergebnis | Nachweis / Einschränkung |
|---|---|---|
| Vollständige normale Testsuite | PASS | Exitcode 0; 2.638 PASS; 1 SKIP; 0 FAIL |
| Vollständige Race-Testsuite | PASS | Exitcode 0; 2.638 PASS; 1 SKIP; 0 FAIL |
| Verbleibender Skip | Erwartet | `TestNSSQoSNativeDNSFibKernelLive`; Host-Kernel ohne `nft_fib` |
| Strikter DNS-FIB-Release-Gate | Erwarteter FAIL | Exitcode 2 hier; fehlende `nft_fib`-Expression wird nicht übersprungen |
| `go vet ./...` | PASS | keine Diagnose |
| `go build ./...` | PASS | CGO-freier nativer Build |
| amd64 Cross-Build | PASS | statisches Linux-ELF |
| arm64 Cross-Build | PASS | statisches Linux-ELF |
| armv7 Cross-Build | PASS | statisches Linux-ELF / EABI5 |
| mipsle softfloat Cross-Build | PASS | statisches Linux-MIPS32-ELF |
| OpenWrt-Layout | PASS | Go-Backend und ABI-Adapter, keine duplizierten Shell-Backends |
| Shell-Syntax | PASS | `sh -n` |
| LuCI-JavaScript-Syntax | PASS | `node --check` |
| OpenWrt Install-Staging | PASS | Dateien, Konfigurationen und Symlinks vorhanden |
| NSS/PPE-Hardwareabnahme | OFFEN | keine echte Qualcomm-Hardware verfügbar/geprüft |

## Race-Start

`make race-isolated` reicht `-race` nur an den äußeren `go test`-Aufruf weiter.
`GOFLAGS=-race` darf für diese Suite nicht global gesetzt werden, da mehrere
E2E-Fixture-Builder absichtlich `CGO_ENABLED=0` verwenden.
