# CHANGES-Go247 – OpenWrt 24.10 und versionierte Go-Toolchains

## Behobener Fehler

Go246 setzte den Host-Go-Pfad immer als
`$(STAGING_DIR_HOSTPKG)/lib/go-$(GO_HOST_VERSION)/bin/go` zusammen. Das ist
für aktuelle Packages-Feeds mit `GO_HOST_VERSION` korrekt, aber nicht für
den OpenWrt-24.10-Feed: Dort ist `GO_HOST_VERSION` nicht definiert und die
Host-Toolchain wird mit dem festen Identifier `cross` unter
`lib/go-cross` installiert. Go246 hätte dadurch auf OpenWrt 24.10 nach
`lib/go-/bin/go` gesucht und den Paketbuild nicht starten können.

## Änderungen

- Normalisiert den Go-Toolchain-Identifier mit einem rückwärtskompatiblen
  Fallback: `GO_HOST_VERSION` wenn gesetzt, andernfalls `cross`.
- Prüft vor `go build`, dass der erwartete Host-Go-Compiler ausführbar ist;
  eine fehlende Toolchain ergibt nun eine konkrete Fehlermeldung samt Pfad.
- Übernimmt OpenWrts `CONFIG_GOLANG_SPECTRE`-Option für unterstützte
  Zielarchitekturen. Bei amd64 und aktivierter Option werden sowohl Compiler
  als auch Assembler mit `-spectre all` aufgerufen.
- Nimmt echte GNU-make-Auswertungstests in
  `go/scripts/verify-openwrt-package.sh` auf: Legacy-Layout `go-cross`,
  versioniertes Layout `go-1.27` und Spectre-Flag-Aktivierung.
- Ergänzt `make -C go test-openwrt-package-build`. Das Skript führt die
  unveränderten `Build/Prepare`- und `Build/Compile`-Makros des echten
  Paketrezepte zweimal aus (Legacy- und versionierter Toolchain-Pfad) und
  baut dabei das Daemon-Binary in einem isolierten Mock-Buildroot.
- Dokumentiert beide Feed-Layouts im OpenWrt-Paket-README.
- Erhöht Paket- und Projektversion auf Go247; der Go-Anwendungscode bleibt
  unverändert.

## Verifikation in dieser Umgebung

- `go/scripts/verify-openwrt-package.sh`: PASS; die GNU-make-Tests lösen
  `lib/go-cross` (OpenWrt 24.10) und `lib/go-1.27` (versioniertes Feed) auf.
  Compiler- und Assembler-Spectre-Flags werden für unterstützte amd64-Ziele
  korrekt aktiviert und für nicht unterstützte Ziele nicht gesetzt.
- `make -C go test-openwrt-package-build`: PASS für beide Varianten. Die
  echten `Build/Prepare`-/`Build/Compile`-Makros erzeugen jeweils ein statisch
  gelinktes amd64-Binary aus dem symlink-angebundenen Paketverzeichnis.
  Der Mock emuliert die Buildroot-Includes; er erstellt ausdrücklich kein IPK.
- `make -C go verify-layout`: PASS.
- `go vet ./...`: PASS.
- CGO-freier nativer Go-Build: PASS.
- Lokaler statischer amd64-Build mit `-gcflags 'all=-spectre all'` und
  `-asmflags 'all=-spectre all'`: PASS; ELF x86-64, statisch gelinkt.
- Shell-Syntaxprüfung der Init-/Prüfskripte und `node --check` für beide
  LuCI-JavaScript-Dateien: PASS.
- `make -C go test-isolated` wurde versucht, aber durch das äußere
  240-Sekunden-Ausführungslimit beendet. Nur `cmd/trafficchartd` hatte bis
  dahin `ok` gemeldet; der Gesamtlauf wird ausdrücklich nicht als PASS gezählt.
  Nach dem Abbruch waren keine Go-Test-/Namespace-Prozesse mehr aktiv.
- Ein echter OpenWrt-SDK-/IPK-Build wurde nicht ausgeführt: Im Arbeitscontainer
  ist kein OpenWrt-SDK/Buildroot installiert. Das Ziel-Target und der
  Firmware-Fork sind im Projekt nicht angegeben; der Container konnte externe
  SDK-Quellen wegen fehlender DNS-Auflösung nicht abrufen.

## Offene Release-Punkte

- Exakter OpenWrt-SDK-Build für das Zielgerät und dessen Firmware-Fork.
- DNS-FIB-/REDIRECT-Live-Test auf dem Zielkernel mit `kmod-nft-fib` und
  `kmod-nft-nat`.
- Projektweite Lizenzentscheidung; `PKG_LICENSE:=NOASSERTION` bleibt ein
  offener Veröffentlichungsblocker.
- Qualcomm-NSS/PPE-Abnahme mit passenden `nss_ifb`-, `nsstbl`- und
  `nssfq_codel`-Komponenten der Zielfirmware.
