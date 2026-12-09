# Go217 – TC-Resolver respektiert `TC_CACHE_TTL`

Go217 portiert die explizite Cache-TTL-Konfiguration aus
`trafficchart-common::tc_resolve_cached()` in den nativen Go-TC-Resolver.

## `TC_CACHE_TTL` bei normalen Shaper-Topologien

Das Shell-Original verwendet `ttl="${TC_CACHE_TTL:-60}"`. Ein nicht gesetzter
oder leerer Wert bedeutet 60 Sekunden; ein gesetzter Integer bestimmt die
Cache-Lebensdauer fuer normale, geformte Topologien. Vor Go217 verwendete Go
immer 60 Sekunden und ignorierte die Umgebungsvariable.

Go liest nun denselben Override. `0` und negative Werte verhindern Cache-Hits;
ein nichtnumerischer oder nicht darstellbarer Wert wird als Cache-Miss
behandelt, statt still auf 60 Sekunden zurueckzufallen. Die Umrechnung in
`time.Duration` wird gegen Ueberlauf gesaettigt. Die Integer-Konvertierung
akzeptiert wie BusyBox `test` umgebenden ASCII-Whitespace, aber keinen Unicode-
Whitespace.

## Shell-Sonderregeln bleiben vorrangig

Die Zuweisungen im Original folgen nach dem konfigurierten Wert und
ueberschreiben ihn fuer Sonderfaelle:

- Raw-Counter-Fallback: immer 10 Sekunden.
- Keine aufgeloeste RX-/TX-Topologie: immer 5 Sekunden.

Go behaelt genau diese Reihenfolge bei; `TC_CACHE_TTL` beeinflusst nur normale
Shaper-Topologien.

## Differential- und Regressionstests

- `TestTCResolveCacheZeroTTLMatchesShippedBusyBoxShell` fuehrt das
  unveraenderte `tc_resolve_cached()` aus `trafficchart-common` zweimal mit
  `TC_CACHE_TTL=0` aus und prueft, dass `tc_resolve()` beide Male aufgerufen
  wird.
- `TestTCResolveCacheWhitespaceTTLMatchesShippedBusyBoxShell` prueft, dass
  `TC_CACHE_TTL=" 5 "` vom Shell-Integervergleich akzeptiert wird und der zweite
  Aufruf aus dem Cache bedient wird.
- `TestResolutionCacheTTLHonorsShellOverrideAndFallbackPrecedence` deckt
  leeren/default, benutzerdefinierten, ASCII-whitespace-umgebenen, Unicode-
  whitespace-haltigen, nullen, negativen und ungueltigen Wert sowie die
  10-/5-Sekunden-Sonderfaelle ab.
- `TestTCResolutionCacheHonorsCustomTC_CACHE_TTL` prueft den produktiven
  Resolver mit einem 2-Sekunden-TTL: ein geaenderter Redirect bleibt vor dem
  Ablauf gecacht und wird beim Ablauf neu aufgeloest.

## Verifikation Go217

Bestanden:

- neue Shell-Differential-, TTL- und TC-Cache-Regressionstests;
- dieselben geaenderten Tests mit Race Detector;
- alle TC-bezogenen Tests (`go test ./internal/traffic -run 'TestTC|TestResolutionCacheTTL'`);
- Testkompilierung aller Pakete (`go test -p 1 ./... -run '^$'`);
- `go vet ./...`, `go build ./...` und `gofmt`-Pruefung;
- statische CGO-freie Linux-Cross-Builds fuer amd64, arm64, armv7 und
  MIPSLE-softfloat;
- `make verify-layout`, `sh -n ../openwrt/trafficchart` und frisches
  `make install DESTDIR=...`-Staging einschliesslich rpcd- und
  Domain-Updater-Symlinks.

Die vollstaendige `go test ./...`-Laufzeitsuite wurde in diesem Schritt nicht
abgeschlossen und ist nicht als bestanden ausgewiesen. Reale OpenWrt-/NSS-/PPE-
Hardwaretests bleiben offen. Go217 ist ein weiterer konkreter Paritaetsschritt,
keine vollstaendige funktionale 1:1-Systemabnahme.
