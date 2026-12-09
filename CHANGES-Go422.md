# Go422 – On-Demand-CPU-Profiling für den Router

Go422 baut auf Go421 auf. Der App-only-DPI-Modus und der gestufte BPF-Attach bleiben unverändert. Neu ist ein bewusst nur bei Bedarf aktivierter Go-CPU-Profiler für den integrierten `trafficchartd`-Prozess.

Nach `SIGUSR2` zeichnet der Daemon 30 Sekunden lang ein `runtime/pprof`-CPU-Profil auf und schreibt es mit Modus 0600 nach `/tmp/trafficchartd-cpu.pprof`. Das Profil umfasst sowohl die Capture-/DPI-Goroutinen als auch den Aggregator, weil beide im selben Go-Prozess laufen. Ohne Signal wird kein Profil geschrieben und kein Sampling gestartet.

Der Profiler wurde auf Linux/ARMv7 statisch mitgebaut. Das Profil muss auf dem Router unter normalem, repräsentativem Traffic aufgenommen und anschließend zur Auswertung übertragen werden. Der Quellcode allein erlaubt keine belastbare Aussage darüber, welche Funktion die gemessenen 28,23 % CPU eines Kerns verursacht.

Go422 unterstützt weiterhin nur ganzzahlige `dpi_risks`-Werte `0`/`1`; `auto` ist kein unterstützter Wert. Standard ist `0`.
