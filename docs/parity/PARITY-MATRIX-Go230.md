# Paritätsmatrix Go230 – sichere Erstellung interner Flash-Ziele

| Originalverhalten | Go230-Portierung | Nachweis |
|---|---|---|
| `_safe_mkdir_flash()` erstellt Root und jede Komponente einzeln mit normalem `mkdir` unter geerbter `umask` | `Mkdir`/`Mkdirat` fordern `0777` an; Kernel-`umask` bestimmt den resultierenden Modus | `TestEnsureDirectoryTreeNoFollowMatchesShippedShellMkdirMode` gegen die extrahierte BusyBox-Funktion |
| Symlink-Komponenten, nicht-kanonische Eltern oder Pfade außerhalb des Root-Verzeichnisses werden abgelehnt | FD-relative `openat(O_NOFOLLOW)`-/`mkdirat()`-Prüfung bleibt aktiv | bestehende Symlink- und Escape-Regressionen |
| Fehler beim Aufbau von `PERSIST_TARGETS` erzeugen einmal `config: cannot create '<target>' safely (symlink in the path?) - target not created` | Startup-Attach meldet denselben Text über `logger -t trafficchart`; Retries bleiben still | `TestInitPersistenceLogsFlashTargetSetupFailureLikeShellOnce` |
| Fehlgeschlagenes Ziel bleibt konfiguriert und erhält den Dateisystem-Retry nach 300 Sekunden | Ziel bleibt in `historyStore.targets`, Zustand `err`, Retry `+300s` | derselbe Startup-/Retry-Test |

Nicht abgenommen: vollständige Projekttestsuite, Race-Gesamtlauf,
OpenWrt-/NSS-/PPE-Hardware und vollständige Gesamtsystemparität.
