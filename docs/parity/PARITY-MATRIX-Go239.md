# Go239 – NSS/SQM-Modulparameter-Redirect

| Shell-Verhalten | Go239-Portierung | Nachweis |
|---|---|---|
| `insmod nss-ifb`-Fehler beendet `sqm_prepare_script()` | Fehler beim Laden des NSS-Moduls bleibt fatal | `TestNSSQoSModuleLoadFailureRemainsFatal` |
| `printf ... > nss_dev_name`-Öffnungsfehler erzeugt ash-Redirect-Diagnose, aber bricht SQM-Start nicht ab | `*os.PathError` mit `Op=open` wird als `sh: can't create …` auf stderr formatiert; der Helfer liefert Erfolg | `TestNSSQoSModuleParameterRedirectContinuesInOriginalBusyBoxShell`, `TestNSSQoSModuleDeviceParameterWriteIsBestEffortLikeShell` |
| Ein Fehler beim `printf`-Schreiben nach erfolgreichem Öffnen ist beim getesteten BusyBox-`printf` still und nicht fatal | `Op=write` wird nicht fatal und löst keine zusätzliche Go-Diagnose aus | `TestNSSQoSModuleParameterWriteAfterOpenIsSilentLikeBusyBoxPrintf` mit `/dev/full` |

## Go239-Verifikation

- Vollständige normale Go-Testsuite: PASS, Exitcode 0; `internal/traffic`
  172,651 s; 2.606 PASS-Ereignisse und 5 explizite Skips.
- Gesamte NSS-/Modul-Testgruppe mit `-race`: PASS.
- Vet, Build, Testkompilierung, gofmt, OpenWrt-Layout, Shell-/LuCI-Syntax,
  amd64/arm64/armv7/MIPSLE-softfloat-Cross-Builds und Install-Staging: PASS.

Vollständiger Race-Gesamtlauf und reale OpenWrt-/NSS-/PPE-Hardwareabnahme bleiben
offen. Diese Änderung belegt keine vollständige Systemparität.
