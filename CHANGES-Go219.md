# Go219 – Wi-Fi-Preflight und Fehlerdiagnose am Shell-Original ausgerichtet

Go219 schliesst einen groesseren Verhaltensunterschied im WLAN-Sampler. Es ist
kein Nachweis vollstaendiger Systemparitaet.

## 1. `trafficchart-wifi`-Preflight

Das unveraenderte Shell-Original beendet den Helper mit Status 0 und leerer
Ausgabe, wenn `iw` nicht gefunden wird oder `/sys/class/ieee80211` keine von
`ls` sichtbaren Eintraege enthaelt. Go218 hat stattdessen in diesen Situationen
bereits nl80211 abgefragt bzw. jeden Verzeichniseintrag als Hardware gewertet.

Go219 bildet die Reihenfolge jetzt nach:

1. `command -v iw`-Suche anhand des Shell-PATH. BusyBox `ash` meldet dabei auch
eine regulaere Datei ohne Execute-Bit; der spaetere Aufruf scheitert dann erst
mit `Permission denied`. Die Go-Suche bildet genau diese Trennung ab und
waehlt bei mehreren PATH-Treffern den ersten.
2. Pruefung auf mindestens einen fuer `ls` sichtbaren Eintrag in
`/sys/class/ieee80211`; dot-prefixed Eintraege allein gelten wie im Original
als leer.
3. Ausfuehrung von `iw dev`; ein nicht-null Exitstatus ist ein Helper-Fehler.
4. BusyBox-AWK-kompatible Feldsuche nach Interfaces vom Typ `AP`, `AP/VLAN`
oder `mesh point`. Andere Typen werden nicht an die Stationserfassung
weitergereicht.
5. Uebergabe genau dieser Kandidatennamen an den nativen nl80211-GET_STATION-
Pfad. Der native Pfad bleibt bestehen; echte Treiber-/Kernel-Hardwareparitaet
ist damit nicht bewiesen.

## 2. Wi-Fi-Fehlerdiagnose

Das Original protokolliert einen fehlgeschlagenen Wi-Fi-Sample maximal einmal
je 60 Sekunden mit `logger -t trafficchart` und dem Praefix `guard: `. Go219
uebernimmt Text, Syslog-Tag, Best-effort-Verhalten und das 60-Sekunden-Limit.
Wi-Fi- und Table-full-Meldungen verwenden in Go denselben 50-Meldungen-Zaehler.

Wichtige Einschraenkung: `glog_msg()` im Shell-Aggregator wird ausserdem an
weiteren Stellen aufgerufen (Device-Merge, Flow-Counter-Rueckgang, Adoption
neuer grosser Flows, kurzer Conntrack-Pass, Reset, Persistence-Zielstatus und
Load-Saturation). Diese Call-Sites sind in Go219 noch nicht alle an den
zentralen Logger angeschlossen. Die globale 50-Meldungen-Paritaet ueber alle
urspruenglichen Diagnosepfade ist deshalb weiterhin offen.

## 3. Neue/erweiterte Differentialtests

- `TestWiFiIWAvailabilityMatchesBusyBoxCommandV`: ausfuehrbare Datei,
  nicht-ausfuehrbare regulaere Datei, Verzeichnis namens `iw` und fehlender
  Treffer gegen `busybox ash`.
- `TestReadWiFiCountersTreatsMissingIWAsValidEmptySample`.
- `TestReadWiFiCountersFindsButCannotExecuteNonExecutableIWLikeBusyBox`.
- `TestIEEE80211DirectoryVisibilityMatchesBusyBoxLSPreflight`: leeres,
  nur verborgenes, sichtbares und gemischtes Verzeichnis.
- `TestParseIWDevInterfacesMatchesShippedBusyBoxAWK`: AP/AP-VLAN/mesh,
  managed sowie das Zuruecksetzen des vorherigen Interface-Namens.
- `TestReadIWDevInterfacesPropagatesCommandFailureAndParsesOutput`.
- `TestWiFiUnavailableWarningMatchesShellRateLimitAndGlobalGuardBudget`.
- `TestAggregatorGuardLoggerMatchesShellLoggerTagAndStreams`.

Zusaetzlich liefen die bestehende BusyBox-Aggregator-Seed-Referenz und der
Wi-Fi-Station-Generation-Lifecycle-Test.

## 4. Verifikation dieses Quellstands

Bestanden:

- fokussierte Wi-Fi-/Guard-/Tooltip-Tests;
- BusyBox-AWK-/`command -v`-/`ls`-Differentialfaelle;
- Aggregator-Seed-Referenz fuer drei Seeds;
- Wi-Fi-Station-Generation-Lifecycle;
- fokussierter Race-Lauf fuer die Wi-Fi-/Guard-Tests;
- `go test ./... -run '^$'` (alle Testpakete kompiliert);
- `go vet ./...`;
- `CGO_ENABLED=0 go build ./...`;
- statische Linux-Builds fuer amd64, arm64, armv7 und MIPSLE-softfloat;
- `make verify-layout`, `sh -n ../openwrt/trafficchart` und frisches
  `make install DESTDIR=...`-Staging einschliesslich rpcd- und
  Domain-Updater-Symlinks.

Nicht abgeschlossen / nicht nachgewiesen:

- `go test ./... -count=1`: wurde durch das aeussere Laufzeitlimit vor einem
  Ergebnis des grossen `internal/traffic`-Pakets beendet;
- reale OpenWrt-/Qualcomm-NSS-/PPE-/ath11k-Hardwaretests;
- direkte Hardware-Differentialmessung zwischen `iw dev IF station dump` und
  dem nativen Go-nl80211-GET_STATION-Pfad;
- vollstaendige Portierung aller originalen `glog_msg()`-Aufrufstellen.

Go219 ist ein konkreter Wi-Fi-Preflight-/Diagnose-Paritaetsschritt. Vollstaendige
funktionale 1:1-Paritaet ist weiterhin nicht erreicht oder abgenommen.
