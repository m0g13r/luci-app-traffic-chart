# Capture the recipe path before rules.mk and package.mk append themselves to
# MAKEFILE_LIST. realpath later resolves OpenWrt's symlink into this repository.
TRAFFICCHART_MAKEFILE:=$(lastword $(MAKEFILE_LIST))
include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-traffic-chart
PKG_VERSION:=1.2.1
PKG_RELEASE:=16
PKG_BUILD_DEPENDS:=golang/host
PKG_BUILD_PARALLEL:=1
PKG_LICENSE:=NOASSERTION

# This recipe is kept inside the source repository and is normally symlinked
# into an OpenWrt tree. Resolve the symlink before walking back to the repo.
TRAFFICCHART_RECIPE_DIR:=$(realpath $(dir $(TRAFFICCHART_MAKEFILE)))
TRAFFICCHART_SOURCE_DIR:=$(realpath $(TRAFFICCHART_RECIPE_DIR)/../../..)

ifeq ($(wildcard $(TRAFFICCHART_SOURCE_DIR)/go/go.mod),)
$(error Cannot find $(TRAFFICCHART_SOURCE_DIR)/go/go.mod; keep this package recipe in the traffic-chart source tree)
endif

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)
# OpenWrt package.mk uses USE_SOURCE_DIR to suppress source downloads. The
# custom Build/Prepare below copies this source into an isolated build dir.
USE_SOURCE_DIR:=$(TRAFFICCHART_SOURCE_DIR)/go

include $(INCLUDE_DIR)/package.mk

# Use the Go version and target architecture selected by the OpenWrt packages
# feed. The project is pure Go and intentionally builds with CGO disabled.
include $(TOPDIR)/feeds/packages/lang/golang/golang-values.mk
# Compatibility fragment is isolated so both feed layouts can be evaluated
# without loading the complete OpenWrt Buildroot make environment.
include $(TRAFFICCHART_RECIPE_DIR)/go-toolchain.mk

# Copy rather than symlink: the output binary must never be written into source.
define Build/Prepare
	rm -rf $(PKG_BUILD_DIR)
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(USE_SOURCE_DIR)/. $(PKG_BUILD_DIR)/
endef

define Build/Compile
	test -x "$(GO_BIN)" || { echo "OpenWrt Go host compiler not found: $(GO_BIN) (build golang/host first)" >&2; exit 1; }
	cd $(PKG_BUILD_DIR) && \
		GOOS="$(GO_OS)" GOARCH="$(GO_ARCH)" \
		$(if $(GO_386),GO386="$(GO_386)") \
		$(if $(GO_AMD64),GOAMD64="$(GO_AMD64)") \
		$(if $(GO_ARM),GOARM="$(GO_ARM)") \
		$(if $(GO_ARM64),GOARM64="$(GO_ARM64)") \
		$(if $(GO_MIPS),GOMIPS="$(GO_MIPS)") \
		$(if $(GO_MIPS64),GOMIPS64="$(GO_MIPS64)") \
		$(if $(GO_PPC64),GOPPC64="$(GO_PPC64)") \
		$(if $(GO_RISCV64),GORISCV64="$(GO_RISCV64)") \
		CGO_ENABLED=0 GOENV=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off \
		GOCACHE="$(GO_BUILD_CACHE_DIR)" GOMODCACHE="$(GO_MOD_CACHE_DIR)" \
		$(GO_BIN) build $(GO_MOD_ARGS) $(TRAFFICCHART_GO_GCFLAGS) $(TRAFFICCHART_GO_ASMFLAGS) -trimpath -buildvcs=false -ldflags="-s -w" \
			-o $(PKG_BUILD_DIR)/trafficchartd ./cmd/trafficchartd
endef

define Package/luci-app-traffic-chart
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=Traffic Chart with native Go backend
  DEPENDS:=$(GO_ARCH_DEPENDS) +luci-base +sqm-scripts +nftables +kmod-nft-core
endef

define Package/luci-app-traffic-chart/description
 LuCI traffic accounting, DNS/SNI attribution, history and NSS/SQM
 classification backed by the native trafficchartd daemon.
endef

define Package/luci-app-traffic-chart/conffiles
/etc/config/trafficchart
endef

define Package/luci-app-traffic-chart/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/trafficchartd $(1)/usr/bin/trafficchartd

	$(INSTALL_DIR) $(1)/usr/share/licenses/luci-app-traffic-chart
	$(INSTALL_DATA) $(TRAFFICCHART_SOURCE_DIR)/openwrt/JA4S-LICENSE-NOTICE.txt $(1)/usr/share/licenses/luci-app-traffic-chart/JA4S-LICENSE-NOTICE.txt
	$(INSTALL_DATA) $(TRAFFICCHART_SOURCE_DIR)/openwrt/NDPI-DESIGN-REFERENCE-NOTICE.txt $(1)/usr/share/licenses/luci-app-traffic-chart/NDPI-DESIGN-REFERENCE-NOTICE.txt

	$(INSTALL_DIR) $(1)/etc/init.d $(1)/etc/config $(1)/etc/sysctl.d
	$(INSTALL_BIN) $(TRAFFICCHART_SOURCE_DIR)/openwrt/trafficchart $(1)/etc/init.d/trafficchart
	$(INSTALL_CONF) $(TRAFFICCHART_SOURCE_DIR)/openwrt/trafficchart.config $(1)/etc/config/trafficchart
	$(INSTALL_DATA) $(TRAFFICCHART_SOURCE_DIR)/openwrt/trafficchart.sysctl $(1)/etc/sysctl.d/99-trafficchart.conf

	$(INSTALL_DIR) $(1)/usr/libexec $(1)/usr/libexec/rpcd $(1)/usr/lib/sqm
	$(LN) /usr/bin/trafficchartd $(1)/usr/libexec/trafficchart-domains-update
	$(LN) /usr/bin/trafficchartd $(1)/usr/libexec/rpcd/luci.trafficchart
	$(INSTALL_DATA) $(TRAFFICCHART_SOURCE_DIR)/openwrt/nss-trafficchart.qos $(1)/usr/lib/sqm/nss-trafficchart.qos
	$(INSTALL_DATA) $(TRAFFICCHART_SOURCE_DIR)/openwrt/nss-trafficchart.qos.help $(1)/usr/lib/sqm/nss-trafficchart.qos.help

	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d $(1)/www/luci-static/resources/view/network
	$(INSTALL_DATA) $(TRAFFICCHART_SOURCE_DIR)/openwrt/luci-app-traffic-chart.json $(1)/usr/share/rpcd/acl.d/luci-app-traffic-chart.json
	$(INSTALL_DATA) $(TRAFFICCHART_SOURCE_DIR)/openwrt/traffic_chart.js $(1)/www/luci-static/resources/view/network/traffic_chart.js
	$(INSTALL_DATA) $(TRAFFICCHART_SOURCE_DIR)/openwrt/trafficchart_config.js $(1)/www/luci-static/resources/view/network/trafficchart_config.js

	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) $(TRAFFICCHART_SOURCE_DIR)/openwrt/luci-app-traffic-chart_menu.json $(1)/usr/share/luci/menu.d/luci-app-traffic-chart.json
endef

define Package/luci-app-traffic-chart/postinst
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] || /etc/init.d/trafficchart enable
endef

define Package/luci-app-traffic-chart/prerm
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] || {
	/etc/init.d/trafficchart disable
	/etc/init.d/trafficchart stop
}
endef

# Install this empty metapackage only when DNS redirect is desired. It pulls
# both FIB and REDIRECT expressions for exactly the selected OpenWrt kernel; it does not
# turn the UCI option on automatically.
define Package/luci-app-traffic-chart-dns-redirect
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=Traffic Chart DNS redirect kernel support
  DEPENDS:=+luci-app-traffic-chart +kmod-nft-fib +kmod-nft-nat
  PKGARCH:=all
endef

define Package/luci-app-traffic-chart-dns-redirect/description
 Optional dependency bundle for Traffic Chart DNS redirect. After installing,
 explicitly enable trafficchart.global.dns_redirect and restart SQM.
endef

define Package/luci-app-traffic-chart-dns-redirect/install
endef

$(eval $(call BuildPackage,luci-app-traffic-chart))
$(eval $(call BuildPackage,luci-app-traffic-chart-dns-redirect))
