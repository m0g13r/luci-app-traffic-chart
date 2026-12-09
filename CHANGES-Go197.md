# Go197 – Verifikationsabschluss fuer Go196, Seed-Sweep ueberall

Go197 aendert **keinen Produktivcode**. Es schliesst die in Go196 ausdruecklich
offenen Verifikationspunkte und macht alle Seed-Differentiale sweepbar.

## Abgeschlossene Verifikation (Stand Go196 + diese Aenderung)

- `internal/traffic`: vollstaendiger Lauf (`-test.v`, BusyBox 1.36.1 ohne
  Applet-Bevorzugung aus `scripts/build-test-busybox.sh` zuerst im PATH):
  948 Tests bestanden, Exit 0.
- `cmd/trafficchartd`: bestanden.
- Breiter Race-Filter (`History|Persist|Calibration|Hist|L2|Mirror`) mit
  `-race`: 106 Tests bestanden, Exit 0, keine Data Races. (Go196 konnte ihn
  wegen des Fuenf-Minuten-Limits nicht bestaetigen; er lief hier als
  entkoppelter Prozess ohne Limit.)
- `go vet ./...` auf amd64, arm (GOARM=7), mipsle (softfloat), arm64 sowie
  `go build ./cmd/trafficchartd` fuer arm, arm64, mipsle: sauber.
- `make verify-layout`: bestanden.
- Seed-Sweeps mit bisher nie benutzten Seeds, alle ohne Abweichung:
  DNS/SNI und IPv6 (Seeds 500-506, 77 Laeufe) sowie Basis-IPv4,
  IID-Mehrdeutigkeit und IPv4-mapped IPv6 (Seeds 600-605, 41 Laeufe).

## Aenderung

- `sweepSeeds()` (in `aggregator_seed_parity_test.go`): feste
  Regressionsseeds plus optional `SEED_SWEEP=a-b`. Jetzt auch fuer die
  Basis-IPv4-Tests und die IPv6-Varianten *ambiguous*/*mapped* (bisher nur DNS
  und IPv6-Basis).

## Grenzen / Offen

- Die Seed-Generatoren decken nur ab, was sie erzeugen; ein Sweep ohne
  Abweichung ist kein Beweis fuer Gleichheit ueber alle Eingaben.
- `persist` mit konfiguriertem Ziel wird seit Go191-196 ueber extrahierte
  Funktions-Differentiale (`persist_flush_one()` u. a.) abgedeckt, nicht ueber
  den End-to-End-Seed-Vergleich.
- Nicht ausgefuehrt, weil die Umgebung es nicht hergibt: echte OpenWrt-/NSS-/
  PPE-Hardware (vier Tests springen: Raw-Socket-Probe, drei NSS-Kernel-Live-
  Tests). Wanduhrabhaengiges Verhalten (APP_HOLD, GONE_GRACE) ist weiterhin
  nur punktuell abgesichert.
- Keine vollstaendige 1:1-Paritaet belegt.
