# Änderungen Go417

Go417 konzentriert sich auf die Reproduzierbarkeit der Erkennung und auf die Vollabnahme des Go416-DPI-Stands.

- **All-Port-DPI-Default:** Ein leerer `NATIVE_DPI_ALL_PORTS`-Export wird nicht länger als expliziter ungültiger Wert interpretiert. UCI-/Default-Fallback greift; ein nichtleerer ungültiger Override bleibt dagegen deaktivierend. Positiv- und Negativtests sichern die Unterscheidung.
- **DNS/TCP-Differentialtest:** Die 40 deterministischen Seeds und alle Modi (IPv4/IPv6, komprimiert/un-komprimiert, DNS-ID sichtbar/ausgeblendet) bleiben Teil der Prüfung. Die BusyBox-Shellreferenz läuft nur einmal je Modus statt für jeden Seed einzeln. Der Test läuft damit in ungefähr 5,4 Sekunden statt die Fixture-Phase mit Hunderten Shellstarts aufzublähen.
- **Domain-Updater-E2E-Fixture:** `domainAPIBase` ist für den Testbuild linker-injizierbar. Der Testserver liefert Release-Metadaten, YAML und Checksum lokal. Der Produktionsdefault bleibt die feste V2Fly-GitHub-API. Statusdateien schreiben weiterhin die kanonische Datenquelle und keinen lokalen Loopback-Host.
- **Risk bitmap:** Die `dpi.map`-Negativprüfung verwirft nicht mehr Bit 51 (das in nDPI 6.0 gültig ist), sondern das erste Bit oberhalb von `NDPI_MAX_RISK` (Bit 61). Die Validierung selbst verwendet weiterhin das dynamische `ndpiRiskMax`-Maskenende.
- **Release:** Quellversion und OpenWrt-Rezept auf Go417 / 417 angehoben.

Die Go416-Protokollerkennungen und Risikoerweiterungen bleiben unverändert enthalten.
