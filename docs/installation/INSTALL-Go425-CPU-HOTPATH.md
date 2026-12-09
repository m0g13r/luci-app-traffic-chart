# Go425 – Router-Messung nach Installation

Nach dem Austausch auf dem Router dieselben Messfenster wie bei Go423/Go424 verwenden:

1. 60-Sekunden-Prozess-CPU-Messung mit `/proc/$PID/stat` und System-CPU aus `/proc/stat`.
2. Neues 30-Sekunden-pprof mit `SIGUSR2`; anschließend `go tool pprof -top -nodecount=50` sowie `go tool pprof -top -cum -nodecount=50` ausführen.

Die Go424-Vergleichswerte waren 26,17 % TrafficChart-CPU und 22,60 % System-CPU. Für einen aussagekräftigen Vorher/Nachher-Vergleich möglichst dieselbe Routerlast und dieselben aktiven Clients/Transfers verwenden.
