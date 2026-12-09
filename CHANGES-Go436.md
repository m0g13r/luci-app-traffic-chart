# Go436 – Flow-Datenhaltung: Capture-MAC-Duplikate entfernen

## Produktionsänderung

Der Capture-MAC-Tracker speicherte denselben Identitätsschlüssel mehrfach:

- `entries` war nach serialisiertem String-Key indiziert.
- `keyCache` hielt zusätzlich einen `captureMACKey -> string`-Cache.
- `captureMACEntry` wiederholte IP, VLAN-ID und VLAN-Presence, obwohl diese
  Werte bereits im Key enthalten waren.
- Der MAC lag zugleich als formatierter String und als `[6]byte` vor.

Go436 ersetzt dies durch `map[captureMACKey]captureMACEntry`. Der Key enthält
`netip.Addr`, VLAN-ID und das VLAN-Presence-Bit; der Value enthält nur sechs
MAC-Bytes und die Ablaufzeit. Der String-Key und der formatierte MAC-String
werden nur beim Export in den Kompatibilitäts-Map-Writer oder in den
Capture-Metadaten-Snapshot erzeugt.

## Erhaltene Semantik

- Unscoped Einträge ignorieren weiterhin eine VLAN-ID, wenn `vlanKnown=false`.
- VLAN-scoped Einträge bleiben nach IP und VLAN-ID getrennt.
- Die bestehende Legacy-Map-Serialisierung und Sortierreihenfolge bleiben
  erhalten.
- Die 10-Minuten-TTL, die Refresh-Halbzeit und das Limit von 2.048 Einträgen
  bleiben erhalten.
- Eviction entfernt die älteste Ablaufzeit; es gibt keinen separaten Cache
  mehr, der synchron bereinigt werden muss.
- Der Aggregator erhält weiter eine unveränderliche `map[string]string` im
  Capture-Snapshot und referenziert sie direkt, ohne Poll-Kopie.

## Audit-Ergebnis der übrigen Datenpfade

- Conntrack-`Flow`: Original-/Reply-Tupel und Zähler sind unterschiedliche
  Richtungen desselben NAT-Flows; Zone, Conntrack-ID/Presence, `ExtraID`, State,
  VLAN-Information und Unchanged-Hinweis werden für Identität, Counter-Baseline,
  Netify-Kontext, VLAN-Join oder Fast-Path benutzt. Keine sichere Feldlöschung.
- Capture-Metadatenstore: Snapshots sind immutable. Native-DPI-, GTP-, VLAN- und
  Capture-MAC-Maps werden bei Versionswechsel neu publiziert und im Aggregator
  direkt per Pointer referenziert; bei unveränderter Version entsteht keine
  zweite Poll-Kopie.
- Native DPI: `nativeDPIMapEntry` ist ein Type-Alias auf `nativeDPIEntry`, keine
  zweite Entry-Struktur. Eine separate Snapshot-Map ist wegen der parallelen
  Producer-/Consumer-Lebensdauer nötig; ein gemeinsames mutierbares Map-Objekt
  wäre ein Data Race.
- SNI/Native DPI teilen bei aktivierter App-DPI bereits die TLS-TCP-Reassembly.
  DPI-Erkennungsregeln, Signaturen, Protokoll-IDs und GTP-Zuordnung bleiben
  unangetastet.

## Messung

`unsafe.Sizeof`-Messung auf dem verwendeten Go-Compiler:

- alter `captureMACEntry`: 80 Byte
- neuer `captureMACEntry`: 32 Byte
- alter Inline-Datenumfang pro Zuordnung (beide Map-Key-/Value-Paare,
  ohne Map-Bucket-Overhead und String-Backing): rund 144 Byte
- neuer Inline-Datenumfang (ein typisierter Key plus Value): rund 64 Byte

Damit sinkt dieser Inline-Anteil um rund 55,6 Prozent. Zusätzlich entfällt der
String-Key-Cache und die dauerhafte MAC-String-Backing-Allocation je Eintrag.
Das ist eine Struktur-/Heap-Layout-Messung, keine gemessene Prozess-RSS-Reduktion.

Mikrobenchmark `BenchmarkCPUDiagCaptureMACObserveV4/V6`, jeweils 5 Läufe auf
Intel Xeon Platinum 8573C, Linux/amd64, `-benchmem`:

| Pfad | Go435 Median | Go436 Median | Änderung |
|---|---:|---:|---:|
| IPv4, wiederholte identische MAC-Beobachtung | 77,33 ns/op | 55,12 ns/op | -28,7 % |
| IPv6, wiederholte identische MAC-Beobachtung | 94,29 ns/op | 56,58 ns/op | -40,0 % |

Die Einzelwerte schwanken; beide Varianten messen in diesem stabilen
Wiederholungsfall 0 B/op und 0 allocs/op. Die Hauptspeicherersparnis entsteht
bei dauerhaft vorgehaltenen unterschiedlichen Capture-MAC-Einträgen, nicht
als Allokationsverbesserung dieses bereits allocationsfreien Wiederholungsfalls.

## Release-Prüfungen

- `go build ./...`: erfolgreich
- `go vet ./...`: erfolgreich
- `go test ./cmd/... -count=1`: erfolgreich
- `internal/traffic`: vollständige Suite erfolgreich (4.516 PASS, 6 SKIP, 0 FAIL)
- OpenWrt-Rezept, Dependency-Graph, SDK-Wrapper-Mock und Package-Build-Mock: erfolgreich
- Zusätzliche OpenWrt-Zielmatrix: wegen äußerem Zeitlimit vor Abschluss abgebrochen; nicht als bestanden gewertet
- Echter R7800-SDK/IPK-Build und Router-Live-Test: weiterhin offen
