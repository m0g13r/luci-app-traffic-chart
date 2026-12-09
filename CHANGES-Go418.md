# Änderungen Go418 – CPU-Last der DPI-Capture-Kette

Go418 ändert den Standard für `dpi_capture_all_ports` / `NATIVE_DPI_ALL_PORTS` von `1` auf `0`.

Der bisherige Default leitete jedes TCP- und UDP-Paket der konfigurierten Capture-Interfaces über AF_PACKET an den Go-DPI-Parser weiter. Das ist erheblich mehr Arbeit als der ursprüngliche Traffic-Chart-Capture-Pfad, der DNS sowie TLS/SNI auf ausgewählten Ports erfasste. Der vollständige TCP/UDP-Mitschnitt ist daher jetzt eine optionale Abdeckungs-Erweiterung statt des Standardbetriebs.

Im Default-Modus bleibt der Kernel-BPF-Filter aktiv und lässt DNS, TLS/SNI-Ports sowie die festgelegten Kandidatenports der implementierten TCP-/UDP-Dissektoren durch. Das reduziert die Zahl der zur Userspace-DPI gelieferten Pakete, ohne die bekannten Dienst-Port-Signaturen abzuschalten. Anwendungen auf zufälligen oder nicht standardisierten Ports können dann allerdings `Unknown` bleiben.

Die Option kann in LuCI unter „Inspect application traffic on all TCP/UDP ports“ gezielt wieder aktiviert werden. Bei einer bestehenden Installation, deren `/etc/config/trafficchart` den Wert bereits explizit auf `1` setzt, bleibt diese bewusste UCI-Einstellung erhalten; zum Umschalten auf den neuen CPU-schonenden Default: `uci set trafficchart.global.dpi_capture_all_ports='0' && uci commit trafficchart && /etc/init.d/trafficchart restart`.

Geändert wurden beide Go-Konfigurationspfade (Aggregator und Capture), die Default-UCI-Konfiguration, die OpenWrt-Beispielkonfiguration, die LuCI-Beschreibung und die Default-/Override-Tests. Der explizite Override `1` bleibt unterstützt.
