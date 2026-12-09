# Go245 – reproduzierbarer vollständiger Race-Lauf in isolierter Namespace

## Ausgangspunkt

Go244 hat den strikten Release-Gate für die optionale nftables-FIB-Expression
`nft_fib` ergänzt. Die vollständige normale Suite und der vollständige Race-Lauf
waren für diesen Stand in der vorherigen Sitzung noch nicht erneut bestätigt.

Ein erster Versuch, den Race Detector über `GOFLAGS=-race` zu aktivieren, hat
außerdem einen Fehler im Teststart sichtbar gemacht: E2E-Tests bauen statische
Fixture-Binaries absichtlich mit `CGO_ENABLED=0`. Ein global vererbtes
`GOFLAGS=-race` trifft auch diese untergeordneten `go build`-Aufrufe und lässt
sie mit „-race requires cgo“ abbrechen. Das war ein Test-Harness-/Startfehler,
kein Race-Befund im Produktivcode.

## Änderung

- Neuer Make-Target `make race-isolated`.
- `scripts/test-isolated-netns.sh` akzeptiert `TRAFFICCHART_TEST_RACE=1` und
  übergibt `-race` direkt an den äußeren `go test`-Prozess.
- `GOFLAGS` wird nicht global verändert; CGO-freie Go-Fixture-Builds in den
  Integrationstests bleiben dadurch unverändert ausführbar.
- Die bestehende private User-/Network-Namespace, UID/GID-Abbildung,
  Loopback-Initialisierung und Aktivierung der Live-NFT-/Paketpfadtests bleiben
  identisch.
- `VERSION` wurde auf Go245 synchronisiert.

Es wurden keine Tests entfernt, keine Skip-Bedingungen abgeschwächt und keine
Kernel-Funktionen simuliert.

## Verifikation in dieser Umgebung

- Vollständige normale Suite über `make test-isolated -json`: Exitcode 0,
  `internal/traffic` 167,662 s, 2.638 PASS-Ereignisse, 1 expliziter Skip,
  0 FAILs.
- Vollständige Race-Suite über `make race-isolated TEST_ARGS=-json`:
  Exitcode 0, `internal/traffic` 195,158 s, 2.638 PASS-Ereignisse,
  1 expliziter Skip, 0 FAILs.
- In beiden Läufen ist der einzige Skip
  `TestNSSQoSNativeDNSFibKernelLive`, weil der verwendete Host-Kernel die
  nftables-FIB-Expression nicht bereitstellt.
- Der strikte Gate `make test-isolated-require-nft-fib` wurde gezielt
  ausgeführt und liefert hier erwartungsgemäß Exitcode 2 (Go-Test-Exitcode 1)
  mit der Diagnose `kernel lacks nft_fib expression`.
- `go vet ./...`: PASS.
- `go build ./...`: PASS.
- Statische Linux-Cross-Builds amd64, arm64, armv7 und mipsle/softfloat:
  PASS; die erzeugten Dateien wurden als statische ELF-Binaries der jeweiligen
  Architektur geprüft.
- `make verify-layout`: PASS.
- `sh -n` für die OpenWrt-/Test-Shellskripte: PASS.
- `node --check` für `traffic_chart.js` und `trafficchart_config.js`: PASS.
- `make install DESTDIR=/tmp/go245-stage`: PASS; Go-Daemon, init-/SQM-
  Adapter, LuCI-Assets, ACL-/Menüdateien, Sysctl- und Config-Dateien sowie
  rpcd-/Updater-Symlinks wurden im Staging-Baum geprüft.

## Noch offen

- Der Host-Kernel stellt `nft_fib` nicht bereit. Die optionale DNS-Redirect-
  Funktion kann deshalb hier nicht freigegeben werden. Auf dem Zielrouter muss
  der strikte Gate mit dem zum installierten Kernel passenden `kmod-nft-fib`
  bestehen.
- Eine reale OpenWrt-/Qualcomm-NSS-/PPE-Hardwareabnahme wurde nicht ausgeführt.
  Die Builds und Namespace-Tests belegen keine Hardwarefreigabe.
