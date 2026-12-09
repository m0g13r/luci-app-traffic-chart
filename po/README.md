# Traffic Chart translations

This application uses the standard LuCI gettext/LMO catalog layout:

- `po/<language>/traffic-chart.po` contains the translations for one language.
- `po/<language>/language-name` optionally contains the native language name shown by LuCI.
- `po/templates/traffic-chart.pot` is the translation template.

The browser-side source uses LuCI's `_()` translation calls. `po2lmo.py` compiles
PO catalogs into LuCI LMO catalogs without requiring a C compiler or an OpenWrt
SDK host tool.

## Build language packages

This repository's application recipe uses OpenWrt `package.mk` (not `luci.mk`),
so SDK builds do not automatically create LuCI translation subpackages. Build
one standard `luci-i18n-traffic-chart-<language>` package per PO directory with:

```sh
./build-i18n.sh
```

This compiles every catalog and creates architecture-independent language
packages using the same `VERSION`-derived package version and release as the
main application. By default, `build-i18n.sh` only builds the translation
packages. To also build the main app package, set `BUILD_MAIN=1` and provide
`ARCH=<OpenWrt architecture>` plus `BIN=<path to an already-built trafficchartd>`.

The two complete release entry points include language packages automatically:

- `./build-all.sh` builds them once after the architecture-specific app and
  optional DNS-redirect meta packages.
- `./openwrt/build-sdk.sh /path/to/sdk` builds them after the SDK's target-
  specific application IPK and writes them to `dist/` by default. Set
  `I18N_OUT=/path/to/output` to change this destination.

Set `BUILD_I18N=0` on either release command to skip translation packages.
`FORMATS=ipk ./build-all.sh` (or `PACKAGE_FORMAT=ipk` for `build-i18n.sh`)
builds IPKs only. An official LuCI `po2lmo` binary can be selected with
`PO2LMO=/path/to/po2lmo`; otherwise the bundled Python 3 compiler is used.

The German catalog includes the settings labels and help texts; keep the source
form markup unchanged when adding or updating translations.
