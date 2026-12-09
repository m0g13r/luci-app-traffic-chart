# Go405 – CPU-Hotpath-Optimierung

Stand: 03.12.2026

## Geänderte Arbeit im Paketpfad

Der Native-DPI-Pfad hat bisher für den bidirektionalen Schlüssel jedes TCP-/UDP-Flows mehrere Textwerte erzeugt: IP-Adressen wurden formatiert, Ports in Strings umgewandelt, Host-Port-Paare zusammengefügt und das Protokoll angehängt. Derselbe Schlüssel wurde unter anderem für `flowStates`, `tlsExtraFlows` und `gtpFlows` verwendet.

Das ist jetzt ein kanonischer, vergleichbarer Go-Wert (`nativeDPIFlowKey`) aus:

- Protokollnummer,
- zwei `netip.Addr`-Werten,
- zwei numerischen Ports.

Die beiden Endpunkte werden ohne Heap-Strings in eine stabile Reihenfolge gebracht. Die Sortierreihenfolge entspricht weiterhin der bisherigen lexikografischen `net.JoinHostPort`-Reihenfolge; die Textdarstellung wird dafür nur in festen Stack-Puffern erzeugt. Die Maps für Native-DPI-Flow-State, TLS-Extra-State und GTP-Flow-State verwenden den vergleichbaren Wert direkt. Die TCP-Richtungsbestimmung verwendet dieselbe Reihenfolge. Ein Regressionstest deckt absichtlich Fälle ab, in denen Text- und numerische IP-/Port-Sortierung voneinander abweichen.

Die zusätzliche TLS-Flow-Zuordnung vergleicht `netip.Addr` und Ports direkt statt pro geprüftem Paket Adress-Strings zu erzeugen.

## Bewusst beibehalten

Die extern veröffentlichten `dpi.map`- und `gtp.map`-Schlüssel sind weiterhin Text-Tupel im bisherigen Format. Die Umwandlung in Strings erfolgt erst beim tatsächlichen Veröffentlichen/Schreiben dieser Daten, nicht mehr für jeden Paketdurchlauf.

Es wurden keine BPF-Filter, Protokoll-Erkennungsregeln, DPI-Funktionen, Erkennungslimits oder Feature-Schalter entfernt oder abgeschaltet. Es wurden für diese Optimierung auch keine zusätzlichen Laufzeit-Logs oder Statistikzähler eingebaut.

## Prüfergebnisse

- `go build ./...`: erfolgreich
- `go vet ./...`: erfolgreich
- `go test ./... -run '^$' -count=1`: erfolgreich; alle Testpakete kompilieren
- gezielte Native-DPI-, nDPI-, DNS-, TLS/SNI-, Capture-Metadaten- und GTP-Regressionen: erfolgreich
- ARMv7, Linux, statisch, `CGO_ENABLED=0`: erfolgreich

Der vollständige `go test ./internal/traffic`-Satz wurde nicht als bestanden gewertet. Ein Live-Capture-Test auf dem Router war in dieser Build-Umgebung nicht möglich. Die Mikrobenchmarks sind keine Messung der gesamten Router-CPU-Last.

Siehe `BENCHMARK-Go405-HOTPATH.md` für Methode und Messwerte.

## Follow-up und Korrektur der früheren Messmethode

Die spätere Prüfung hat gezeigt, dass die früheren `processPacket*ManyFlows`-
Benchmarks unklassifizierte Flows verwendeten und nach dem Detection-Budget
teilweise den frühen Give-up-Pfad maßen. Sie sind kein ausreichender Nachweis
für den Dauerbetrieb bereits erkannter Flows. Die korrigierte Messung und die
Folgeoptimierung sind in `CPU-HOTPATH-FOLLOWUP.md` dokumentiert.
