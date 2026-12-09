# Go405 CPU-Hotfix-Kandidat (nicht als Release abgenommen)

Dieses Quellarchiv basiert auf dem bereitgestellten `traffic-port-go-go405-abgenommen.zip` (Go405). Es enthält einen eng begrenzten CPU-Hotfix-Kandidaten für zwei vermeidbare Arbeiten im Paketpfad:

1. Der dynamische UDP-/TFTP-BPF-Filter wird nicht mehr nach jedem Paket neu aufgebaut, sondern nur dann, wenn sich die TFTP-Portmitgliedschaft tatsächlich ändert. Die periodische Ablaufbereinigung bleibt bestehen.
2. Die SNI-Metadaten-Engine prüft TCP-Pakete außerhalb der TLS/SNI-Portmenge nicht mehr erst nach dem Parsen des Rohpakets. Die TLS-Portprüfung verwendet eine numerische Map.

## Validierung

Erfolgreich:

- gezielte Regressionstests für dynamische TFTP-Ports, SNI-Portfilter, TLS/SNI-Filterpfad und DPI-Registry
- `go vet ./internal/traffic ./cmd/trafficchartd`
- statischer Linux/ARMv7-Build (`GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0`)

Nicht abgeschlossen:

- `go test ./...` lief in der verfügbaren Umgebung in ein Zeitlimit; die vollständige Testsuite ist daher nicht als bestanden zu werten.
- kein Benchmark unter identischer Netzwerklast auf einem Netgear R7800
- kein OpenWrt-IPK-Build und kein Live-Test auf dem Router

**Wichtig:** Das Archiv ist ein Kandidat zum Testen, keine freigegebene Go406-Version und kein Beleg dafür, dass der gesamte Go-Port bereits weniger CPU als die Originalarchitektur benötigt. Die Architekturunterschiede (insbesondere die in Go integrierte DPI gegenüber dem separaten Netifyd-Pfad der Originalimplementierung) bleiben bestehen.
