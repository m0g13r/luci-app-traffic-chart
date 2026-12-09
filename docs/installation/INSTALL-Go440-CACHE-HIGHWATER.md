# Go440 – Installation und Upgrade

Go440 ist der nächste interne Conntrack-Cache-Schritt nach Go439. Die
OpenWrt-Paketversion lautet **440**; `VERSION` und das Paket-Makefile sind
synchronisiert.

Für einen manuellen Austausch auf einem bereits eingerichteten Zielgerät ist
das Binary `bin/trafficchartd-go440-armv7` vorgesehen. Vor dem Austausch
müssen Architektur, ABI und die bestehende Init-/UCI-Konfiguration geprüft
werden. Das Binary ist ein statischer ARMv7-Cross-Build, kein vollständiges
OpenWrt-IPK.

SHA-256-Prüfung aus dem Projektverzeichnis:

```sh
sha256sum -c bin/trafficchartd-go440-armv7.sha256
```

Die Änderung betrifft interne Cache-Map-/Slice-Kapazitäten nach großen
Conntrack-Lastspitzen. Es wurden keine öffentlichen Flow-Felder oder
persistierten Formate geändert. Ein echter OpenWrt-24.10.6-SDK-/R7800-IPK-Build
und ein Router-Live-Test müssen vor einem Geräte-Rollout separat erfolgen.
