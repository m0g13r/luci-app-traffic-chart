GO ?= go
OUT ?= build
LDFLAGS ?= -s -w
CGO_ENABLED ?= 0
NODE ?= node

# OpenWrt staging/install locations. DESTDIR may point at a package root.
PREFIX ?= /usr
SYSCONFDIR ?= /etc
LIBDIR ?= $(PREFIX)/lib
LIBEXECDIR ?= $(PREFIX)/libexec
RPCD_ACL_DIR ?= $(PREFIX)/share/rpcd/acl.d
LUCI_MENU_DIR ?= $(PREFIX)/share/luci/menu.d
LUCI_RESOURCEDIR ?= /www/luci-static/resources
SQM_LIBDIR ?= $(LIBDIR)/sqm

.PHONY: test test-luci test-trafficchart-heat-slot-sample-count test-trafficchart-config-validation test-isolated test-isolated-require-nft-fib race race-isolated vet build clean cross cross-mipsle live-nft-test verify-openwrt-package verify-openwrt-dependencies verify-layout test-history-year-topk test-openwrt-package-build test-openwrt-target-matrix test-openwrt-sdk-script test-i18n-build test-build-all-fresh install

test:
	$(GO) test ./...
	$(MAKE) test-luci NODE="$(NODE)"
	$(MAKE) test-build-all-fresh

# Run every LuCI JavaScript regression script, including newly added edge-case tests.
test-luci:
	@set -e; for test in ./scripts/test-*.js; do echo "==> $$test"; $(NODE) "$$test"; done

# Keep the date-specific Heat-Slot sample-count regression in the default QA suite.
test-trafficchart-heat-slot-sample-count:
	$(NODE) ./scripts/test-trafficchart-heat-slot-sample-count.js

# Verify legacy custom HOUR_SEC intervals remain visible in the heatmap and drilldown.
test-trafficchart-heatmap-duration:
	$(NODE) ./scripts/test-trafficchart-heatmap-duration.js

# Validate LuCI setting constraints against the matching backend contracts.
test-trafficchart-config-validation:
	$(NODE) ./scripts/test-trafficchart-config-validation.js

# Run the complete suite with real packet/NFT integration enabled. The broad
# UID/GID map keeps chroot --userspec tests functional (setgroups stays allowed),
# while the private network namespace supplies CAP_NET_ADMIN/CAP_NET_RAW.
test-isolated:
	GO="$(GO)" ./scripts/test-isolated-netns.sh $(TEST_ARGS)

# Release gate: the complete DNS redirect rule (FIB + REDIRECT expressions)
# must be available in the running kernel. This target fails instead of
# recording a skip when either required expression is missing.
test-isolated-require-nft-fib:
	TRAFFICCHART_REQUIRE_NFT_FIB=1 GO="$(GO)" ./scripts/test-isolated-netns.sh $(TEST_ARGS)

# Full suite with the race detector. Pass -race only to the outer go test
# command; do not leak GOFLAGS=-race into CGO-free helper builds launched by
# integration tests.
race-isolated:
	TRAFFICCHART_TEST_RACE=1 GO="$(GO)" ./scripts/test-isolated-netns.sh $(TEST_ARGS)

race:
	$(GO) test -race ./internal/traffic

vet:
	$(GO) vet ./...

build:
	mkdir -p $(OUT)
	CGO_ENABLED=$(CGO_ENABLED) $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(OUT)/trafficchartd ./cmd/trafficchartd

# Manual cross-build examples only; OpenWrt package builds get ABI values from the active feed.
# MIPS is kept separate because its Go toolchain build is substantially slower
# in constrained build environments and ABI/float mode must match the router.
# Override for manual ARM builds when needed (5, 6 or 7). The OpenWrt package
# does not use this default; it takes the ABI from the active target feed.
GOARM ?= 5

cross:
	mkdir -p $(OUT)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(OUT)/trafficchartd-linux-amd64 ./cmd/trafficchartd
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(OUT)/trafficchartd-linux-arm64 ./cmd/trafficchartd
	GOOS=linux GOARCH=arm GOARM=$(GOARM) CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(OUT)/trafficchartd-linux-arm-goarm$(GOARM) ./cmd/trafficchartd

cross-mipsle:
	mkdir -p $(OUT)
	GOOS=linux GOARCH=mipsle GOMIPS=softfloat CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(OUT)/trafficchartd-linux-mipsle ./cmd/trafficchartd

# Install or stage the complete Go/OpenWrt runtime. LuCI itself remains the
# existing JavaScript UI; only its view assets, ACL and menu metadata are copied.
# Example cross-architecture staging:
#   GOOS=linux GOARCH=arm64 CGO_ENABLED=0 make install DESTDIR=/tmp/trafficchart-root
install: build
	install -D -m 0755 $(OUT)/trafficchartd $(DESTDIR)$(PREFIX)/bin/trafficchartd
	mkdir -p $(DESTDIR)$(LIBEXECDIR)
	ln -sfn $(PREFIX)/bin/trafficchartd $(DESTDIR)$(LIBEXECDIR)/trafficchart-domains-update
	install -D -m 0755 ../openwrt/trafficchart $(DESTDIR)$(SYSCONFDIR)/init.d/trafficchart
	mkdir -p $(DESTDIR)$(SYSCONFDIR)/config
	@if [ -e "$(DESTDIR)$(SYSCONFDIR)/config/trafficchart" ]; then \
		echo "preserving existing $(SYSCONFDIR)/config/trafficchart"; \
	else \
		install -m 0644 ../openwrt/trafficchart.config $(DESTDIR)$(SYSCONFDIR)/config/trafficchart; \
	fi
	install -D -m 0644 ../openwrt/trafficchart.sysctl $(DESTDIR)$(SYSCONFDIR)/sysctl.d/99-trafficchart.conf
	install -D -m 0644 ../openwrt/nss-trafficchart.qos $(DESTDIR)$(SQM_LIBDIR)/nss-trafficchart.qos
	install -D -m 0644 ../openwrt/nss-trafficchart.qos.help $(DESTDIR)$(SQM_LIBDIR)/nss-trafficchart.qos.help
	install -D -m 0644 ../openwrt/traffic_chart.js $(DESTDIR)$(LUCI_RESOURCEDIR)/view/network/traffic_chart.js
	install -D -m 0644 ../openwrt/trafficchart_config.js $(DESTDIR)$(LUCI_RESOURCEDIR)/view/network/trafficchart_config.js
	install -D -m 0644 ../openwrt/luci-app-traffic-chart.json $(DESTDIR)$(RPCD_ACL_DIR)/luci-app-traffic-chart.json
	install -D -m 0644 ../openwrt/luci-app-traffic-chart_menu.json $(DESTDIR)$(LUCI_MENU_DIR)/luci-app-traffic-chart.json
	mkdir -p $(DESTDIR)$(LIBEXECDIR)/rpcd
	ln -sfn $(PREFIX)/bin/trafficchartd $(DESTDIR)$(LIBEXECDIR)/rpcd/luci.trafficchart
	@echo "Traffic Chart staged under $(if $(DESTDIR),$(DESTDIR),/)"

# Run inside a disposable user/network namespace with a broad UID/GID map:
#   unshare --user --net --map-users 0:0:65536 --map-groups 0:0:65536 \
#     sh -ec 'ip link set lo up; make live-nft-test'
live-nft-test:
	ip link set lo up
	TRAFFICCHART_LIVE_NFT_TEST=1 $(GO) test ./internal/traffic -run 'TestNSSQoSNativeKernelLive|TestNSSQoSNativeDNSFibKernelLive' -v -count=1
	TRAFFICCHART_LIVE_NFT_PACKET_TEST=1 $(GO) test ./internal/traffic -run '^TestNSSQoSNativePacketPathLive$$' -v -count=1

clean:
	rm -rf $(OUT) trafficchartd

# Validate the native OpenWrt package recipe and its optional kernel split.
verify-openwrt-package:
	./scripts/verify-openwrt-package.sh

verify-openwrt-dependencies:
	./scripts/verify-openwrt-dependencies.sh

# Verify range-specific Top-10/12/16/24 + Other in the installed LuCI source.
test-history-year-topk:
	$(NODE) ./scripts/test-history-year-topk.js

# Run the real package recipe's prepare/compile macros against a minimal
# Buildroot stub for supported OpenWrt Go target architectures.
test-openwrt-package-build:
	GO="$(GO)" ./scripts/test-openwrt-package-build.sh

# Cross-compile for every architecture selector admitted by OpenWrt 24.10's Go feed.
test-openwrt-target-matrix:
	GO="$(GO)" ./scripts/test-openwrt-target-matrix.sh

# Exercise the target-independent SDK wrapper with a disposable SDK-shaped mock tree.
test-openwrt-sdk-script:
	./scripts/test-openwrt-sdk-script.sh


# Verify build-all does not package stale binaries across separate invocations.
test-build-all-fresh:
	./scripts/test-build-all-fresh-binary.sh

# Exercise the release language-pack pipeline without producing installable packages.
test-i18n-build:
	./scripts/test-i18n-build.sh

# Keep the deployment tree free of duplicate shell backend implementations.
# The rc.common and sqm-scripts files are framework ABI adapters only.
verify-layout: verify-openwrt-package
	@test -x ../openwrt/trafficchart || { echo "missing native rc.common adapter" >&2; exit 1; }
	@test -f ../openwrt/nss-trafficchart.qos || { echo "missing sqm-scripts ABI adapter" >&2; exit 1; }
	@if find ../openwrt -maxdepth 1 -type f -name 'trafficchart-*' | grep -q .; then \
		echo "duplicate trafficchart shell backend found in openwrt/" >&2; exit 1; \
	fi
	@test ! -d ../legacy-reference || { echo "legacy backend tree must not be shipped" >&2; exit 1; }
	@echo "OpenWrt layout OK (Go backend + rc.common/sqm-scripts ABI adapters + LuCI UI)"
