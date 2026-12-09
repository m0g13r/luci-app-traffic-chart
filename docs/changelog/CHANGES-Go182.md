# Go182 – PPE-WAN-Filtertext wie BusyBox-Grep vergleichen

Der direkte Vergleich von `tc_ppe_find_wan()` in `trafficchart-common` mit
`TCCollector.findPPEWAN()` zeigte eine konkrete Textparitätsabweichung. Das
Shell-Original verwendet zwei case-sensitive Prüfungen:

- `grep -Fq "dst_mac $mac"` sucht die MAC-Textfolge bytegetreu.
- `grep -Eq 'skbedit priority (8|0x0*8)([[:space:]]|$)'` akzeptiert nur die
  exakt kleingeschriebene Tokenfolge.

Go181 hatte vorher den gesamten Filtertext kleingeschrieben und die
Priority-Regel mit `(?i)` case-insensitive kompiliert. Dadurch erkannte Go
synthetische/abweichende Filtertexte als PPE-WAN, die das ausgelieferte
BusyBox-Shellskript nicht erkennt. Außerdem kleinschrieb Go die gelesene
Sysfs-MAC, obwohl das Original deren Text unverändert in den `grep`-Suchstring
einsetzt.

Go182 entfernt diese Normalisierung und bildet beide Originalprüfungen
case-sensitive nach. Die Validierung mit `net.ParseMAC` bleibt erhalten.

## Differentialtest

`TestPPEWANFilterMatchingIsCaseSensitiveLikeBusyBoxGrep` führt die echte
`tc_ppe_find_wan()`-Funktion aus `trafficchart-common` unter BusyBox aus und
vergleicht deren Ergebnis mit `TCCollector.findPPEWAN()` bei identischen
Sysfs-, Filter- und injizierten Devlink-Daten. Sechs Fälle werden geprüft:

1. kanonischer `dst_mac`-/`skbedit priority 8`-Treffer;
2. großgeschriebenes `DST_MAC` wird abgelehnt;
3. großgeschriebenes `SKBEDIT PRIORITY` wird abgelehnt;
4. großgeschriebene Sysfs-MAC wird nur bei identischer Schreibweise im Filter
   akzeptiert;
5. abweichende MAC-Schreibweise wird abgelehnt;
6. `skbedit priority 0x08` wird wie im Original akzeptiert.

Vor dem Produktivcode-Fix schlugen die beiden Großschreibungsfälle fehl:
Go erkannte `eth0`, das Original lieferte keinen Treffer. Nach dem Fix stimmen
alle sechs Fälle überein.

## Verifikation in dieser Revision

Bestanden:

- neuer BusyBox-Differentialtest: 6/6;
- derselbe neue Test separat mit `-race`;
- fokussierte PPE-/TC-Referenztests einschließlich CPU-Port-Fallback,
  Runtime-L3-WAN, WAN-Cache-Failover und Default-Route;
- `go test ./... -run '^$'` (Projekt-Test-Compile);
- `go vet ./...`;
- `make verify-layout`;
- `sh -n openwrt/trafficchart`;
- `gofmt`-Prüfung.

Eingeschränkt/nicht abgeschlossen:

- `make cross` erzeugte das statische Linux/amd64-Binary; der gesamte
  Cross-Build-Lauf wurde beim nächsten Architektur-Build durch das äußere
  Laufzeitlimit beendet. ARM64/ARMv7 sind in dieser Revision nicht als
  erfolgreich gebaut ausgewiesen.
- Die vollständige Projekttestsuite, ein vollständiger Race-Lauf und reale
  OpenWrt-/Qualcomm-NSS-/PPE-Hardwaretests wurden nicht abgenommen.
