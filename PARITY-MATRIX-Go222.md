# Paritätsmatrix Go222 – NSS/SQM-Start und Hotplug

| Originalverhalten | Go222-Portierung | Nachweis / Grenze |
|---|---|---|
| `sqm_start()` mit leerem `IFACE` | Stiller Exitstatus 1 aus einem `ExitStatus()`-Fehler, bevor Lifecycle-Aktionen starten | Unveränderte `sqm_start()`-Funktion mit BusyBox `sh`; echter `trafficchartd`-Helper: Status 1, 0 Ausgabebytes |
| Hotplug-Guard bei gesetztem `ACTION`, `INTERFACE`, `DEVICE` | Erfolg von `tc qdisc show dev nssifb` unterdrückt Start; Fehler lässt Start weiterlaufen | Extrahierter Original-Guard mit Fake-`tc` unter BusyBox, Exitstatus 0/1; Go-Lifecycle-Tests |
| Qdisc-Abfrage auf vorhandenem Device | rtnetlink `RTM_GETQDISC` mit dem konkreten Interfaceindex; jede erfolgreiche Qdisc-Liste genügt, nicht nur Root-Qdisc | `TestShowNSSQdiscUsesPerInterfaceNetlinkDumpStatus`; Loopback live erfolgreich |
| Nicht vorhandenes `nssifb` bzw. fehlgeschlagener Qdisc-Dump | Fehler wird als fehlgeschlagene Shell-Abfrage behandelt; Hotplug-Start läuft weiter, auch wenn ein separater Link-Existenztest positiv wäre | `TestNSSQoSStartHotplugContinuesWhenQdiscShowFailsEvenIfLinkExists` |
| Globaler TC-Qdisc-Collector | Index 0 behält den bisherigen globalen Dump bei; Per-Device-Query ist eine zusätzliche Funktion | `TestKernelTCQdiscDump` und `TestShowNSSQdiscUsesPerInterfaceNetlinkDumpStatus` |
| SQM-Lifecycle nach Guard | WAN-Wait, Modul, IFB, Policy und Egress/Ingress-Reihenfolge bleiben erhalten | gesamte gezielte `TestNSSQoS*`-Gruppe |

## Verifikation und Grenzen

Die fokussierte NSS-/Qdisc-Gruppe besteht. `go test ./... -run '^$'` kompiliert
beide Testpakete; `go vet ./...` und `CGO_ENABLED=0 go build ./...` bestehen.
Der echte Helper-Aufruf bestätigt den leeren-IFACE-Exitstatus. OpenWrt-Layout,
Install-Staging, Shellsyntax sowie statische Builds für amd64, arm64, ARMv7
und MIPSLE-softfloat bestehen.

Der fokussierte Race-Lauf wurde vom äußeren 300-Sekunden-Limit beendet und ist
nicht bestanden/nicht abgeschlossen. Die vollständige Laufzeittestsuite wurde
in diesem Schritt nicht abgeschlossen. Drei optionale Live-Netfiltertests
wurden mangels isoliertem Netns übersprungen. Echte SQM-/NSS-/PPE-Hardware ist
nicht getestet. Vollständige funktionale 1:1-Parität bleibt offen.
