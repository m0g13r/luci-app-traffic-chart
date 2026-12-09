# OpenWrt 24.10's Go feed installs golang/host under lib/go-cross and does
# not export GO_HOST_VERSION. Newer feeds use the selected version (for
# example 1.27) as the directory name. Keep both layouts working.
TRAFFICCHART_GO_HOST_VERSION_ID:=$(if $(strip $(GO_HOST_VERSION)),$(GO_HOST_VERSION),cross)
GO_BIN:=$(STAGING_DIR_HOSTPKG)/lib/go-$(TRAFFICCHART_GO_HOST_VERSION_ID)/bin/go

# Target architecture and ABI are taken exclusively from the active OpenWrt
# packages feed's golang-values.mk. Do not special-case BOARD/SUBTARGET here:
# the same package recipe must remain usable with every architecture admitted
# by GO_ARCH_DEPENDS on OpenWrt 24.10 and later.

# Match OpenWrt's golang-package Spectre policy for supported target CPUs.
# Go's compiler and assembler both receive the mitigation when requested.
ifeq ($(GO_TARGET_SPECTRE_SUPPORTED),1)
  PKG_CONFIG_DEPENDS+=CONFIG_GOLANG_SPECTRE
  ifdef CONFIG_GOLANG_SPECTRE
    TRAFFICCHART_GO_GCFLAGS:=-gcflags "all=-spectre all"
    TRAFFICCHART_GO_ASMFLAGS:=-asmflags "all=-spectre all"
  endif
endif
