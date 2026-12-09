# Go235 – Domain-Updater: fehlgeschlagene stderr-Umleitung

| Originalverhalten | Go235-Portierung | Nachweis |
|---|---|---|
| `2>"$one"` schlägt fehl: ash startet den Downloader nicht, gibt `ash: can't create ...` aus und setzt den durch `|| rc=$?` behandelten Fehlerpfad fort | Go gibt dieselbe Diagnose aus, startet den Downloader nicht und behält Retry-/Fallback-Semantik bei | `TestDomainFetcherReportsDownloaderRedirectFailureLikeShell` |
| Fehlerdiagnose benennt `EISDIR`, `ENOTDIR`, `ENOENT`, `EACCES`/`EPERM`, `ENOSPC` und `EROFS` in ash-üblicher Form | errno-zu-Text-Abbildung in `domainShellRedirectError()` | derselbe BusyBox-Differentialtest; zusätzliche errno-Zuordnungen im Helper |

## Verifikation Go235

- Domain-Downloader-/Fetch-/Diagnosetests: bestanden.
- Dieselbe fokussierte Testgruppe mit `-race`: bestanden.
- Vollständige `go test ./... -count=1`-Suite für Go235: noch auszuführen.
- Vollständiger Race-Lauf und reale OpenWrt-/NSS-/PPE-Hardwareabnahme bleiben
offen.
