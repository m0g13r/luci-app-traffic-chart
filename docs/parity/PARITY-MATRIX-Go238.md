# Go238 – NSS/SQM-Stop-Fehlerparität

| Shell-Verhalten | Go238-Portierung | Nachweis |
|---|---|---|
| `nft delete table inet qos_custom 2>/dev/null` ignoriert Fehler und verwirft stderr | `runNSSQoSStop()` ignoriert `ops.deleteTable()`-Fehler vollständig und fährt mit IFB-Cleanup fort | `TestNSSQoSStopSuppressesNFTDeleteFailureLikeShippedShell` gegen BusyBox-ash |
| `sqm_stop()` liefert trotz fehlgeschlagener Tabellenlöschung Erfolg | Go-Stop gibt auch nach Tabellenlöschfehlern `nil` zurück | derselbe Differentialtest |

## Go238-Verifikation

- Neue Stop-Differentialregression und bestehende NSS/SQM-Stop-Tests: PASS.
- Gesamte NSS/SQM-Lifecycle-Gruppe mit `-race`: PASS.
- Vollständige normale Go-Testsuite: PASS, Exitcode 0; `internal/traffic`
  160,296 s; 2.602 PASS-Ereignisse, 5 explizite Skips.
- Testkompilierung, Build, Vet, OpenWrt-Layout, Shell-/JavaScript-Syntax,
  amd64/arm64/armv7/MIPSLE-softfloat-Cross-Builds und Install-Staging: PASS.

Vollständiger Race-Gesamtlauf und reale OpenWrt-/NSS-/PPE-Hardwareabnahme
bleiben offen. Diese Ergänzung belegt keine vollständige Systemparität.
