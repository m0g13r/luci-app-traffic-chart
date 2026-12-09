# Go213 – Persistenz: initiale Timeout-Isolation fuer Storage-Zugriffe

Go213 fuehrte die nativen `trafficchartd persist`-Operationen (`check`, `read`,
`append`, `replace`) in einem separaten Helperprozess aus. Dadurch wurden
blockierende Dateioperationen aus dem Aggregatorprozess ausgelagert. Bei
aktivierter Deadline sendet Go zunaechst SIGTERM und eskaliert nach einer
kurzen Wartefrist zu SIGKILL. stdout bleibt geerbt, stderr wird wie beim
Shell-Aufruf `2>/dev/null` verworfen.

Der initiale Go213-Port enthielt drei nun bekannte Abweichungen zum
Shell-Original:

1. `PERSIST_TIMEOUT` wurde nur aus der Environment gelesen. Das Original ruft
   `tc_cfg PERSIST_TIMEOUT 10 int` auf und akzeptiert deshalb auch
   `trafficchart.global.persist_timeout`, wobei eine explizite Environment-
   Variable Vorrang hat.
2. Go213 wandte den Timeout auch bei fehlendem `timeout`-Applet an. Das
   Original setzt `TOUT`/`TOUT4` nur bei erfolgreichem
   `command -v timeout`; ohne Applet gibt es keine Deadline und bei
   konfigurierten Persistenzzielen wird eine Warnung ueber
   `logger -t trafficchart` ausgegeben.
3. Go213 eskalierte 250 ms nach SIGTERM zu SIGKILL. Der Originalaufruf hat
   keine `-k KILL_SECS`-Option; BusyBox sendet nur SIGTERM und wartet, auch
   wenn der Helper das Signal ignoriert.

Diese Abweichungen wurden in Go214 durch `typedSetting` mit UCI-/Environment-
Vorrangfolge, shell-kompatible Applet-Suche, unbegrenzten Helper-Aufruf bei
fehlendem Applet, originale Logger-Meldung und das SIGTERM-ohne-SIGKILL-
Verhalten korrigiert.

Go213 war damit ein Zwischenschritt. Es ist keine vollstaendige funktionale
1:1-Systemabnahme. Details zur korrigierten Implementierung: `CHANGES-Go214.md`
und `PARITY-MATRIX-Go214.md`.
