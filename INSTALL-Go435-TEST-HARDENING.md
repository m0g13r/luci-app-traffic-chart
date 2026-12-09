# Go435 – Build und Test

Go435 enthält dieselben Laufzeit-/Paketfunktionen wie Go434. Die Runde ändert
primär Testharness und Test-Lifecycle; die OpenWrt-Paketversion lautet 435.

## Lokale Prüfung

```sh
cd go
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go build ./...
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go vet ./...
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go test ./... -count=1 -timeout=20m -parallel=4
```

Die `-parallel=4`-Einstellung begrenzt die Go-Testparallelität ausdrücklich.
BusyBox-DNS-Orakel besitzen zusätzlich ein eigenes Zehn-Sekunden-Limit und
werden beim Timeout mitsamt ihrer Prozessgruppe beendet.

## OpenWrt

Mit einem SDK ab OpenWrt 24.10, dessen Feeds zur Ziel-Firmware passen:

```sh
./openwrt/build-sdk.sh /path/to/extracted-openwrt-sdk
```

Der SDK-Build nutzt Toolchain, Zielarchitektur und ABI aus dem SDK selbst. Ein
SDK-/Paket-Mock ist kein Ersatz für einen echten IPK-Build. Der Router-Live-Test
muss auf einem konkreten Zielgerät mit passender Firmware und freigegebenem
Zugang erfolgen.
