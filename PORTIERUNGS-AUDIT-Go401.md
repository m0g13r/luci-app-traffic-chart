# Portierungs-Audit Go401

## Buildkorrektur

Der erste Cross-Build für den R7800-Ziel-ABI legte fehlende Typdefinitionen im
SCTP-SACK-Pfad offen (`nativeSCTPSack`, `nativeSCTPSackGapBlock`). Beide Typen
sind jetzt definiert und enthalten kumulative TSN-ACK, a_rwnd, Gap-Ack-Blöcke
und Duplicate-TSNs. Das behebt den konkreten Compilerfehler aus Go400.

## Router-Binary

- Ziel: Linux ARM, EABI5, GOARM=7 (Cortex-A15 / NEON / VFPv4)
- CGO: deaktiviert; statisch gelinkt
- Go-Compiler: 1.23.2 (lokale Umgebung; OpenWrt-SDK-eigener Go-Compiler wurde
  mangels lokal verfügbarem SDK nicht verwendet)
- Externe Go-Abhängigkeit: `github.com/corazawaf/libinjection-go` v0.2.2
- Modulquelle: mitgelieferter lokaler Go-Proxy; Prüfsummen aus `go.sum`
- Hardening: vorhandener isolierter Patch für libinjection wurde angewandt
- Binary: für einen `--check-config`-Test per `/tmp` vorgesehen

## Grenzen

Kein OpenWrt SDK-/IPK-Build, keine Ausführung auf dem echten Router, kein
privilegierter Capture-Test, keine Langzeit-/NSS-/Kernelvalidierung. Der
bestehende `trafficchart`-Dienst bleibt unverändert. Das Test-Binary darf noch
nicht als Ersatz für `/usr/bin/trafficchartd` installiert werden.
