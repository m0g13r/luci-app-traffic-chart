# Go404 – Vollabnahme von Go403 und Testkorrektur

Kein Funktionsschritt. Go404 ist die vollständige Abnahme des Standes Go403,
für den das Audit die Gesamtsuite ausdrücklich als nicht ausgeführt
auswies.

## Abnahme (Go 1.22.2, linux/amd64-Host, Referenz-BusyBox 1.36.1)

- `go build`, `go vet`, `gofmt`: fehlerfrei.
- Cross-Build: arm (GOARM=5 und 7), arm64, mips/mipsle (softfloat), 386
  (softfloat), amd64.
- `go test ./...` mit `CGO_ENABLED=0`: grün.
- `go test -race ./...`: grün, keine Data Races.
- `GOARCH=386 CGO_ENABLED=0 go test ./...` (32-Bit-Referenz-BusyBox mit
  `BB_EXTRA_CFLAGS="-m32 -msse2 -mfpmath=sse"`): grün.
- Capture-/BPF-/MAC-/Timestamp-/Paket-Tests als ARMv7-Binary unter
  `qemu-arm-static`: bestanden. Die Emulation stellt kein AF_PACKET bereit;
  der echte Socketpfad ist damit nicht abgedeckt.

## Aliasing-Prüfung für den wiederverwendeten Empfangspuffer (Go403)

Einmaliger Test (nicht eingecheckt): `processPacket` arbeitete auf einer Kopie
des Payloads, die danach mit 0xA5 überschrieben wurde; die gesamte Suite lief
mit dieser Vergiftung grün. Kein Zustand der getesteten DPI-Pfade (TCP/QUIC/
DNS/SCTP-Reassembly u. a.) hält einen Zeiger auf den Paketpuffer über das
Paket hinaus. Das belegt nicht, dass Pfade ohne Testabdeckung sicher sind.

## Korrigiert

- `TestGo364SCTPChunkPaddingAndMultipleChunks` schlug fehl: Der Test benutzte
  als neutralen Chunk Typ 10, der seit der Association-Logik COOKIE-ECHO ist
  und mit leerem Cookie zu Recht abgelehnt wird (RFC 9260). Der Test nimmt
  jetzt einen HEARTBEAT-Chunk (Typ 4). Produktivcode unverändert.

## Offen

Nicht ausgeführt: OpenWrt-SDK-/IPK-Build, Live-Capture und die vom Audit
verlangte Vorher-/Nachher-Messung Go401 gegen Go403 auf dem R7800. Eine
CPU-Reduktion ist unbelegt. Bekannte 32-Bit-Abweichung von `int()` ≥ 2^31:
siehe `CHANGES-Go390.md`.
