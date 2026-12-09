# Go244 – strikter Release-Gate für nft_fib

## Ausgangspunkt

Go243 hat vier der fünf zuvor expliziten Capability-Skips durch echte
Kernel-/Sockettests ersetzt. Übrig blieb `TestNSSQoSNativeDNSFibKernelLive`,
weil der verfügbare Host-Kernel die nftables-FIB-Expression nicht bereitstellt.
Die aktuelle Umgebung bestätigt das: `modprobe nft_fib` meldet, dass das Modul
für Kernel `6.18.57` nicht vorhanden ist. Die Kernel-Konfiguration enthält
keinen `CONFIG_NFT_FIB`-Eintrag und `/lib/modules/6.18.57` existiert nicht.

## Änderung

- Neuer Make-Target `test-isolated-require-nft-fib`.
- Der DNS-FIB-Live-Test behält im portablen Modus den expliziten Skip, wenn
  `nft_fib` fehlt.
- Mit `TRAFFICCHART_REQUIRE_NFT_FIB=1` wird derselbe Kernelzustand zum harten
  Testfehler. Ein Release, das DNS-Redirect verspricht, kann damit nicht mehr
  versehentlich mit einem Skip als grün durchgehen.
- OpenWrt- und Packaging-Dokumentation stellt klar: `dns_redirect` ist
  standardmäßig aus; bei Aktivierung wird `kmod-nft-fib` passend zum exakt
  installierten Kernel-Build benötigt.
- `VERSION` wurde auf Go244 synchronisiert.

Es wurde kein `t.Skip` entfernt und keine Kernel-Funktion simuliert.

## Verifikation in dieser Umgebung

- Direkter isolierter Lauf von `TestNSSQoSNativeDNSFibKernelLive`: erwarteter
  Feature-Skip mit konkreter Meldung `kernel lacks nft_fib expression`.
- `modprobe nft_fib`: nicht verfügbar, da für `6.18.57` kein passendes
  Modulverzeichnis vorhanden ist.
- Der neue Make-Gate `make test-isolated-require-nft-fib` wurde mit einem
  gezielten Testfilter ausgeführt und schlägt hier erwartungsgemäß mit Exitcode
  2 fehl (Go-Test-Exitcode 1), weil diese Umgebung die erforderliche
  Kernel-Expression nicht bereitstellt.
- Die portablen Kerneltransaktions-, Paketpfad- und Raw-Sockettests bestehen
  erneut in einer isolierten Network-Namespace.
- Dieselben vier Live-Prüfungen bestehen erneut mit `go test -race`.
- `go vet ./...`, `go build ./...` und `make verify-layout` bestehen.
- Ein erneuter Cross-Build-Lauf wurde nach erfolgreichem amd64-Build durch das
  äußere Zeitlimit beendet; ARM64/ARMv7/MIPSLE sind in dieser Go244-Sitzung
  daher nicht erneut bestätigt.

## Noch offen

Ein vollständiger Suite-Lauf war in dieser Arbeitsumgebung nicht stabil
reproduzierbar: erneute Läufe wurden beim umfangreichen Domain-Updater-E2E
durch äußere Zeitlimits beendet. Einzelne betroffene E2E-Gruppen und die
Kernel-/Paketpfad-Live-Tests bestanden isoliert. Der vollständige Race-Lauf,
weitere Cross-Builds und eine reale OpenWrt-/Qualcomm-NSS-/PPE-Hardwareabnahme
bleiben offen.
