# Go240 – NSS-Qdisc-Partial-Install wie im Shell-Original

## Gefundene Abweichung

Das unveränderte `traffic-chart_original/nss-trafficchart.qos` installiert jede
Shaping-Richtung in zwei Schritten:

1. `add_nsstbl()` legt die Root-Qdisc `1:` an.
2. `add_nssfq_codel()` legt darunter die Child-Qdisc `10:` an.

Schlägt der zweite Schritt fehl, gibt `add_nssfq_codel()` Status 1 zurück und
`egress()`/`ingress()` melden den Richtungsfehler. Das Shell-Original löscht die
bereits erfolgreich erstellte Root-Qdisc dabei nicht. `sqm_start()` versucht
anschließend weiterhin die jeweils andere Richtung und liefert am Ende den
aggregierten Fehlerstatus.

Go hat die Root-Qdisc nach einem fehlgeschlagenen Child-Install bisher mit
`routeQdiscDeleteRoot()` zurückgerollt. Damit wich der Kernelzustand vom
Shell-Original ab und spätere SQM-Operationen konnten ein anderes Ergebnis
sehen.

## Korrektur

`RunNSSQoSQdiscInstall()` delegiert die sequentielle Installation jetzt an
`installNSSQdiscPair()`. Der Helfer stoppt bei einem Root-Fehler, versucht bei
erfolgreichem Root-Add die Child-Qdisc und gibt einen Child-Fehler zurück,
ohne die Root-Qdisc zu entfernen. Die bisherige automatische Rollback-Logik
wurde entfernt.

`runNSSQoSStart()` behält das Shell-Verhalten bei: Ein fehlgeschlagener
Egress-Versuch verhindert den Ingress-Versuch nicht; der Fehler wird für den
abschließenden Startstatus gesammelt. Ein erfolgreich installierter
Ingress-Zweig wird nach dem Ein-Sekunden-Delay weiterhin hochgesetzt.

## Differential- und Regressionstests

`TestNSSQdiscPartialInstallStateMatchesShippedShell` extrahiert die originalen
`add_nsstbl()`- und `add_nssfq_codel()`-Funktionen aus
`traffic-chart_original/nss-trafficchart.qos` und führt sie unter BusyBox-ash
mit einem protokollierenden `tc`-Stub aus. Abgedeckt sind Root-Fehler,
Child-Fehler sowie vollständige Installation. Die Shell-Sequenz wird mit dem
Go-Install-Helfer verglichen; insbesondere darf beim Child-Fehler kein
`qdisc del` stattfinden.

`TestNSSQoSStartKeepsEgressRootAfterLeafFailureAndContinuesIngress` prüft den
Lebenszyklus über beide Richtungen: Die Egress-Root bleibt bestehen, der
Ingress-Install läuft weiter und `nssifb` wird nach erfolgreichem Ingress
hochgesetzt.

## Verifikation Go240

Die Qdisc-Partial-Install- und DNS-Restore-Änderungen sind im vollständigen
Go241-Lauf mit enthalten. Die NSS-/Qdisc-Regressionen und der DNS-Restore-
Differentialtest bestehen außerdem im fokussierten Race-Lauf. Die vollständigen
Ergebnisse des Go241-Quellstands stehen in `CHANGES-Go241.md`; vollständiger
Race-Gesamtlauf und reale NSS/PPE-Hardwareabnahme bleiben offen.

## Zusätzlicher Performance-Fix beim DNS-Restore

Die Go240-Vollsuite überschritt zunächst das äußere 300-Sekunden-Limit. Das
JSON-Protokoll zeigte `TestDNSCacheEvictionAndFlushOrderMatchBusyBoxAWK` als
aktiven Test. Die isolierte Reproduktion bestätigte eine unnötig quadratische
Restore-Operation: `loadExisting()` fügte jeden DNS-Eintrag über
`rememberEntryOrder()` ein; diese Funktion rief bisher `ensureEntryOrder()`
auf und scannte damit bei jedem Datensatz die komplette bisherige Map erneut.

`rememberEntryOrder()` trägt neue Restore-/Runtime-Einträge jetzt direkt in
die AWK-Order-Struktur ein. Die vollständige Reparatur manuell gesetzter bzw.
älterer Map-Zustände bleibt in `ensureEntryOrder()` an Eviction- und Flush-
Grenzen bestehen. Damit bleiben Traversalreihenfolge und Eintragsreihenfolge
unverändert, während der normale Restore inkrementell bleibt.

`TestDNSCacheEvictionAndFlushOrderMatchBusyBoxAWK` bestätigt weiterhin die
BusyBox-AWK-Victim- und Flush-Reihenfolge. Die isolierte Laufzeit des Tests
sank im aktuellen Lauf von 13,03 s auf 0,21 s (Testzeit; erster
Build-/Testprozess insgesamt 16,15 s).
