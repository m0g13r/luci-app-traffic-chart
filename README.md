# LuCI Traffic Chart

LuCI Traffic Chart is a network traffic monitor for **OpenWrt and LuCI**. It combines a native Go backend with the LuCI web interface and the required OpenWrt and SQM integration.

The `trafficchartd` daemon collects and aggregates connection and packet metadata. The LuCI interface presents traffic statistics, application and host attribution, and historical views.

**Current package version:** `1.2.1-r16`

- [Documentation index](docs/README.md)
- [Go backend documentation](go/README.md)
- [OpenWrt integration](openwrt/README.md)
- [Runtime dependencies](openwrt/DEPENDENCIES.md)
- [Supported build targets](openwrt/TARGETS.md)

## Features

- Conntrack-based traffic accounting with additional packet capture for protocol and host attribution.
- LuCI views for traffic statistics, applications, devices, hosts, flows, and history.
- DNS- and TLS/SNI-based metadata enrichment.
- Persistent traffic history with daily and yearly views. Calendar-based retention is combined with explicit bucket-count and file-size limits.
- NSS/SQM integration using the Go implementation, nftables rules, and the SQM plugin interface.
- Optional DNS redirection through a separate package. It is disabled by default and requires kernel modules matching the router's exact kernel build.

See the [OpenWrt integration guide](openwrt/README.md) for implementation details and limitations.

## Repository layout

| Path | Contents |
|---|---|
| `go/` | Go module, `trafficchartd` daemon, backend implementation, tests, and Go build targets |
| `openwrt/` | OpenWrt init/procd integration, configuration, LuCI JavaScript, ACL/menu definitions, and package recipes |
| `po/` | Translation templates and language catalogs |
| `build/` | Generated translation artifacts |
| `traffic-chart_original/` | Original/reference files retained for comparison and porting work; not used as the Go runtime path |
| `docs/` | Change logs, acceptance reports, parity matrices, audits, installation notes, benchmarks, and architecture documents |

The LuCI interface remains JavaScript. The Go daemon provides the native backend. The `openwrt/trafficchart` and `openwrt/nss-trafficchart.qos` files are integration adapters for procd and the SQM plugin ABI; they are not a second full shell-based backend.

## OpenWrt requirements

The package targets **OpenWrt 24.10 and later**. Use a Buildroot, SDK, package feed, LuCI feed, Go toolchain, and kernel packages that all belong to the same OpenWrt release and firmware configuration.

The main package declares these direct runtime dependencies:

- `luci-base`
- `sqm-scripts`
- `nftables`
- `kmod-nft-core`
- A target architecture supported by the active OpenWrt Go feed

`golang/host` is a build dependency; it is not required on the router. Additional dependencies are resolved through the corresponding OpenWrt feeds.

### Target architectures

The OpenWrt 24.10 Go-feed list in [openwrt/TARGETS.md](openwrt/TARGETS.md) includes these `ARCH` values:

`aarch64`, `arm`, `i386`, `i686`, `loongarch64`, `mips`, `mips64`, `mips64el`, `mipsel`, `riscv64`, and `x86_64`.

This is a toolchain target list, **not a blanket hardware or kernel compatibility statement**. NSS offload, vendor qdiscs, kernel ABI compatibility, and live packet paths must be checked on the actual target device.

### Package formats

- OpenWrt 24.10 and older opkg-based releases use **IPK** packages.
- OpenWrt 25.12 and later use **APK** packages.

Do not mix IPK and APK packages. An IPK build is not an installation alternative for an OpenWrt 25.12-or-later router.

### Optional DNS redirection

The main package does not require `kmod-nft-fib` or `kmod-nft-nat`. These are pulled in only by the optional `luci-app-traffic-chart-dns-redirect` metapackage. DNS redirection is disabled by default. Any required kernel modules must match the installed kernel build exactly.

## Build

### Recommended: matching OpenWrt SDK

Run this from the repository root:

```sh
./openwrt/build-sdk.sh /path/to/extracted-openwrt-sdk
```

The SDK wrapper reads the SDK package-format configuration and builds the main package together with the optional language and DNS-redirection packages in the appropriate format.

### Integrate into an OpenWrt Buildroot

The native package recipe is located at `openwrt/package/traffic-chart/`. Link that directory into the Buildroot tree as `package/traffic-chart`, then build it with the matching OpenWrt configuration and feeds.

Useful package checks are:

```sh
make -C go verify-openwrt-dependencies
make -C go verify-openwrt-package
make -C go verify-layout
```

### Build and test the Go backend locally

```sh
cd go
make build
make test
make vet
make race
```

The `make test` target includes Go tests, JavaScript regression tests, and a check that build invocations do not package stale binaries. Some tests may require additional host capabilities, depending on the test and whether kernel or network-namespace features are involved.

## Install

Install the package format that matches the router and use package files produced by the same build.

**OpenWrt 25.12 and later (APK):**

```sh
apk add --allow-untrusted ./luci-app-traffic-chart-*.apk
```

**OpenWrt 24.10 (IPK/opkg):**

```sh
opkg install ./luci-app-traffic-chart_*.ipk
```

Run the wildcard command only in a directory containing the intended Traffic Chart package files from that build. Install the optional DNS-redirection metapackage only when that feature is required and the matching kernel modules are available.

## Tests and verification limits

The repository includes Go unit and regression tests, LuCI JavaScript tests, package/dependency checks, SDK orchestration fixtures, and cross-compilation checks. Useful entry points include:

- `make -C go test`
- `make -C go vet`
- `make -C go test-openwrt-package-build`
- `make -C go test-openwrt-target-matrix`
- `make -C go test-openwrt-sdk-script`
- `make -C go test-isolated`

A mock or cross-compilation test does not replace a real build with the target SDK or a live test on the target router. Kernel/nftables live tests, NSS offload, and hardware compatibility remain target-specific release checks. Current results and outstanding items are recorded in the [audit report](docs/audit/AUDIT_REPORT.txt) and the related documents in the [documentation index](docs/README.md).

## Version and change history

The package version is recorded in [VERSION](VERSION) and in the OpenWrt package definition. Go backend notes are maintained in [go/README.md](go/README.md). Historical change logs are organized under [docs/changelog/](docs/changelog/), with acceptance reports and parity evidence linked from the [documentation index](docs/README.md).

## Licensing and third-party notices

There is currently no top-level `LICENSE` file providing a single license statement for the entire repository. The package recipe uses `PKG_LICENSE:=NOASSERTION`; this must not be interpreted as blanket licensing permission for every component. Third-party and design notices include:

- [Go third-party notices](go/THIRD_PARTY_NOTICES.md)
- [JA4S license notice](openwrt/JA4S-LICENSE-NOTICE.txt)
- [nDPI design reference notice](openwrt/NDPI-DESIGN-REFERENCE-NOTICE.txt)

Review the applicable notices and component licenses before redistribution or commercial use.
