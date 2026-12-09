# Go405 acceptance (full verification, no code changes)

Environment: Go 1.22.2 linux/amd64; reference BusyBox 1.36.1 built by
`scripts/build-test-busybox.sh`. Ubuntu's `busybox-static` is unsuitable: it
prefers applets over PATH stubs, causing 15 stub tests to fail.

| Check | Result |
|---|---|
| `go build ./...`, `go vet ./...`, `gofmt -l` | Passed without errors |
| `go test ./...` (CGO disabled, reference BusyBox) | Passed (`internal/traffic`: 146 s) |
| Cross-builds: ARM (GOARM=5/7), ARM64, MIPS/MIPSLE (soft-float), 386 (soft-float), amd64 | All build successfully |
| `scripts/verify-openwrt-package.sh` | OK (recipe, dependencies, checksums, patches) |
| RPC methods: original vs. Go `rpcd` | Identical (6/6) |
| Original helper commands vs. Go subcommands | All covered |

With the system `mawk` instead of BusyBox, 25 awk/printf parity tests fail.
This is an environment mismatch, not a porting defect.

## Not performed (not possible in this environment)

OpenWrt SDK/IPK build, privileged AF_PACKET live capture, and measurements on
R7800/NSS hardware. The Go403 optimization has not yet been measured.

## Protocols still without detection

See `CHANGES-Go405-DPI-PROTOCOLS-CANDIDATE.md`: BitTorrent has Netify ID 37
(the earlier statement that no ID was available was incorrect); eDonkey,
Gnutella, Syncthing, XDMCP, HSRP, Tuya LAN and Mumble have been added. RakNet
and World of Warcraft remain open.
