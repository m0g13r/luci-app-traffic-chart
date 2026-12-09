# Portierungs- und Testaudit Go417

## Teststatus

- Vollständige Suite: `go test ./... -count=1 -timeout=160s` — **PASS**.
- Paket `cmd/trafficchartd` — PASS.
- Paket `internal/traffic` — PASS, 140,812 s.
- Paket `internal/traffic/libinjection` — PASS.
- Compile-only-Prüfung: `go test ./... -run '^$' -count=1` — PASS.
- `go build ./...` — PASS.
- `go vet ./...` — PASS.

## Release-Artefakt

- ARM: `GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0`.
- ELF: 32-bit ARM EABI5, statisch gelinkt, stripped.
- SHA-256: `06ab29cef47a3d6e3899ebb1e11041737494922fc7e5e383dd0c2a297cdaf8bf`.

## OpenWrt-Prüfungen

- `scripts/verify-openwrt-package.sh` — PASS, Paketversion 417.
- `scripts/verify-openwrt-dependencies.sh` — PASS.
- **Nicht** durchgeführt: echter OpenWrt-SDK-/IPK-Build. Die Verifier prüfen Rezept, Abhängigkeitsgraph, Toolchain-Weitergabe und Paketmetadaten, erzeugen aber kein IPK.

## Netz-/Hardwaregrenzen

- Domain-Updater-Testbuild nutzt lokalen HTTP-Fixture-Server. Produktionsdefault bleibt die V2Fly-GitHub-API.
- Kein privilegierter AF_PACKET-Live-Capture auf dem Router ausgeführt.
- Kein Router-/NSS-/Kernel-Leistungstest.
- Keine real installierte Netify-Agent-v5-Community-Signaturdatei in diesem Abnahmelauf.
- Keine vollständige 1:1-Parität mit nDPI 6.0 oder Netify Agent v5 beansprucht.
