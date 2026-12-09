# Go244 – DNS-FIB-Release-Gate

| Bereich | Ergebnis |
|---|---|
| nftables-FIB-Expression im aktuellen Host-Kernel | Nicht verfügbar (`nft_fib` fehlt) |
| Portabler Live-Test ohne Required-Flag | Expliziter Feature-Skip bleibt sichtbar |
| `TRAFFICCHART_REQUIRE_NFT_FIB=1` | Fehlende Expression wird zum harten Fehler |
| OpenWrt `dns_redirect`-Standard | `0` (deaktiviert) |
| Voraussetzung bei aktiviertem DNS-Redirect | Passendes `kmod-nft-fib` für den installierten Kernel-Build |

## Neue Release-Gates

- `make test-isolated`: vollständige Suite mit echten Capability-Tests;
  fehlende optionale Kernel-FIB-Expression bleibt als Skip sichtbar.
- `make test-isolated-require-nft-fib`: identische Namespace-/Testausführung,
  aber fehlendes `nft_fib` führt zu FAIL statt SKIP.

Die optionale DNS-Redirect-Funktion darf nur als freigegeben gelten, wenn der
strikte Gate auf dem Zielkernel besteht. Die übrigen NSS-/Paketpfadtests
ersetzen diese Prüfung nicht.

## Erneute Verifikation

- Kerneltransaktion, Paketpfad IPv4/IPv6, Raw-Socket-Shutdown und ICMPv6-Probe:
  PASS, jeweils erneut im isolierten Network-Namespace.
- Dieselben vier Live-Prüfungen mit Race Detector: PASS.
- `go vet ./...`, `go build ./...`, `make verify-layout`: PASS.
- DNS-FIB-Defaultlauf: SKIP (Kernel-Feature fehlt); strikter Make-Gate:
  erwarteter FAIL.
- Vollständige Suite, vollständiger Race-Lauf und nicht-amd64-Cross-Builds:
  in dieser Sitzung nicht erneut bestätigt.
