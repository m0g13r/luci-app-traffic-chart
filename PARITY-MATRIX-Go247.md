# PARITY-MATRIX-Go247

| Bereich | Ergebnis | Nachweis / Einschränkung |
|---|---|---|
| OpenWrt 24.10 Go-Toolchain-Pfad | Implementiert | Fallback auf `lib/go-cross`, wenn das Feed `GO_HOST_VERSION` nicht setzt |
| Versionierte Go-Toolchain | Implementiert | `lib/go-$(GO_HOST_VERSION)`, geprüft mit `GO_HOST_VERSION=1.27` |
| Früher Fehler bei fehlendem Compiler | Abgefangen | Expliziter ausführbarer-Datei-Check vor dem Build |
| OpenWrt Spectre-Mitigation | Implementiert | `-gcflags` und `-asmflags` bei unterstützter CPU und `CONFIG_GOLANG_SPECTRE` |
| GNU-make Toolchain-Konfiguration | PASS | Legacy-/versionierte Pfade sowie Spectre-Flag-Auswahl |
| Tatsächliche Build/Prepare- und Build/Compile-Makros | PASS | `make test-openwrt-package-build` mit Go-cross und Go-1.27-Layout; erstellt Mock-Binary, kein IPK |
| Go-Anwendungscode | Unverändert | Diese Version ändert ausschließlich OpenWrt-Paketintegration und Prüfungen |
| `go vet ./...` und CGO-freier Build | PASS | Im aktuellen Go247-Arbeitsbaum ausgeführt |
| Statischer amd64-Spectre-Build | PASS | `-gcflags` und `-asmflags` jeweils mit `all=-spectre all` |
| Vollständige isolierte Testsuite Go247 | NICHT BESTÄTIGT | Versuch wurde nach 240 Sekunden durch das äußere Ausführungslimit beendet; keine FAIL-Aussage, aber auch kein PASS-Nachweis |
| Vollständige normale Go-Suite | Nicht erneut ausgeführt | Letzter dokumentierter vollständiger Nachweis: Go245, 2.638 PASS, 1 nachvollziehbarer Kernel-SKIP, 0 FAIL |
| Vollständige Race-Suite | Nicht erneut ausgeführt | Letzter dokumentierter vollständiger Nachweis: Go245, 2.638 PASS, 1 nachvollziehbarer Kernel-SKIP, 0 FAIL |
| Echter OpenWrt-SDK-/IPK-Build | OFFEN | Kein SDK/Buildroot verfügbar; Zielgerät und Firmware-Fork nicht angegeben |
| DNS-FIB-/REDIRECT-Live-Test | ZIELKERNEL ERFORDERLICH | Host-Kernel unterstützt die benötigten Expressions nicht |
| Projektweite Lizenz | RELEASE-BLOCKER | Keine Lizenzdatei/-deklaration im Projekt; `NOASSERTION` bleibt Platzhalter |
| Qualcomm NSS/PPE-Hardware | OFFEN | Kein passender Router und keine Ziel-Firmware in der Umgebung |

## Unveränderte Paketaufteilung

- `luci-app-traffic-chart`: Daemon, LuCI/rpcd/SQM-Integration und NFT-Core.
- `luci-app-traffic-chart-dns-redirect`: optionales Metapaket mit
  `kmod-nft-fib` und `kmod-nft-nat`; DNS-Redirect bleibt standardmäßig aus.
