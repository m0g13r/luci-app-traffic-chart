# Go242 – NSS-Sysfs-Redirect-Byteparität

| Shell-Verhalten | Go242-Portierung | Nachweis |
|---|---|---|
| `>` öffnet `nss_dev_name` zum Schreiben und truncatet vorhandenen Inhalt | `os.OpenFile(..., os.O_WRONLY|os.O_TRUNC, 0)` | `TestSetNSSIFBDeviceMatchesPrintfRedirectBytes` |
| `printf '%s' "$IFACE"` hängt keinen Zeilenumbruch an | `io.WriteString(f, iface)` schreibt exakt den Interface-Namen | BusyBox-ash-Bytevergleich |
| Vorhandene Restdaten werden durch Redirect entfernt | Test startet beide Zieldateien mit längerem Altinhalt und vergleicht Shell-/Go-Bytes | `TestSetNSSIFBDeviceMatchesPrintfRedirectBytes` |
| Öffnungsfehler des Sysfs-Parameters bleibt nicht fatal | Bereits Go239: ash-Diagnose auf stderr, SQM-Vorbereitung fährt fort | `TestNSSQoSModuleParameterRedirectContinuesInOriginalBusyBoxShell` |
| Schreibfehler nach erfolgreichem Öffnen bleibt still und nicht fatal | Bereits Go239: keine zusätzliche Go-Diagnose, Fortsetzung | `TestNSSQoSModuleParameterWriteAfterOpenIsSilentLikeBusyBoxPrintf` |
| Fehler beim Laden von `nss_ifb` bleibt fatal | Modul-Ladefehler werden vor dem Parameter-Write zurückgegeben | `TestNSSQoSModuleLoadFailureRemainsFatal` |

Die vollständigen Verifikationsergebnisse stehen in `CHANGES-Go242.md`.
Vollständiger Race-Gesamtlauf und reale OpenWrt-/NSS-/PPE-Hardwareabnahme
bleiben offen.
