# Go442 – Build- und Installationshinweise

Go442 verändert nicht das Laufzeitverhalten des Daemons. Es ergänzt einen
Benchmark, der die bestehende Double-Buffer-Strategie gegen das experimentelle
Verwerfen der Spare-Generation abwägt. Die produktive Double-Buffer-Strategie
bleibt unverändert.

Lokale Prüfungen aus `go/`:

```sh
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go test ./...
go build ./...
go vet ./...
```

Der OpenWrt-Paketstand ist auf Version 442 gesetzt. Für ein Gerät ist wie
bisher ein Build mit dem passenden echten OpenWrt-SDK erforderlich. Der hier
beigefügte ARMv7-Build ist ein statisch gelinktes Linux/ARM-Binary, aber kein
R7800-SDK-IPK und kein Live-Gerätetest.
