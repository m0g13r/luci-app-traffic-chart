# Go435 – Testharness-Härtung und Suite-Korrekturen

Go435 konzentriert sich auf reproduzierbare und abbrechbare Differentialtests.
Produktive Erkennungsregeln, DPI-/GTP-Zuordnung und persistierte Map-Formate
bleiben gegenüber Go434 unverändert.

## Änderungen

- `runShippedDNSOnce` begrenzt jeden Aufruf des unveränderten
  `trafficchart-dns`-Shell-Orakels auf zehn Sekunden. Der Prozess läuft in einer
  eigenen Prozessgruppe; bei Timeout wird die gesamte Gruppe per SIGKILL
  beendet. `WaitDelay` begrenzt zusätzlich das Warten auf geerbte Pipes.
- Die großen DNS-, DNS-HTTPS-, DNS-IPv6- und IPv6-LAN-Prefix-Seed-Tests starten
  ihre externen Shell-Prozesse nicht mehr mit unbeschränktem `t.Parallel()`.
  Das verhindert Prozessstürme und verwaiste BusyBox-Prozesse nach einem
  abgebrochenen Testlauf.
- `TestIPv6LANPrefixSeedPatternMatchesShippedHelperUnderBusyBox` verwendete
  `t.Setenv` innerhalb eines `t.Parallel()`-Subtests. Go verbietet diese
  Kombination, weil sie globale Prozessumgebungsvariablen verändert. Der
  Seed-Test läuft daher seriell und prüft weiter alle 120 Seeds.
- Der RPC-Reset-Timeout behält produktiv 24 Prüfungen im Abstand von jeweils
  einer Sekunde bei. Der isolierte End-to-End-Test-Build überschreibt nur das
  interne Poll-Intervall per Linker-Flag; die unveränderte Shell bekommt einen
  gezählten No-op-`sleep`-Shim. Dadurch prüft der Test weiter exakt 24
  Timeout-Schritte, ohne 24 Sekunden Echtzeit zu verbrauchen.

## Kompatibilität

- Der GTP-Native-Map-Lookup akzeptiert weiterhin gültige Forward-Tuples mit
  Zielport 0. Die dazugehörige Regression `TestNativeGTPMapLookupPreservesZeroPortForwardTuple`
  wurde ausgeführt.
- `TestNativeDPIMapDoesNotOverrideConcreteDomainApp` prüft weiterhin, dass
  eine konkrete Domain-App Vorrang behält, während Native-DPI-Protokoll- und
  Master-IDs erhalten bleiben.
- Der Produktivwert des RPC-Poll-Intervalls bleibt `1s`; nur der eigens aus dem
  Test heraus gebaute Hilfsdaemon verwendet ein kürzeres Intervall.
- OpenWrt-Paketversion wird auf 435 synchronisiert.
