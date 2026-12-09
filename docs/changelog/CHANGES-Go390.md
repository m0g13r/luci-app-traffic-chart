# Go390 – CGO-freie und 32-Bit-Abnahme

Kein neuer Funktionsumfang. Go390 prüft den Stand erstmals so, wie er auf
OpenWrt gebaut wird (`CGO_ENABLED=0`, auch 32-Bit) und behebt, was dabei
auffiel.

## Fehler behoben (produktiv relevant)

- `waitRDNSWithoutSignalTrap()` benutzte `select {}`. In einem CGO-freien Build
  (OpenWrt-Paket und `go/Makefile` setzen `CGO_ENABLED=0`) bricht die
  Deadlock-Erkennung der Go-Runtime den Prozess dann mit Exit 2
  („all goroutines are asleep“) ab, statt auf SIGTERM zu warten. Jetzt
  Schlafschleife mit `time.Sleep(time.Hour)`, wie die Shell-Sleep-Loops des
  Originals. Der Test dafür schlug nur ohne cgo an und war in den bisherigen
  Läufen (mit cgo) unsichtbar.

## Abnahme

- `go build` für arm64, arm (GOARM=5/7), mips/mipsle (softfloat), mips64,
  mips64le, riscv64, loong64, 386 (softfloat), amd64: alle bauen.
- `go test ./...` mit `CGO_ENABLED=0` auf amd64: grün.
- `GOARCH=386 CGO_ENABLED=0 go test ./...` (nativ lauffähig auf amd64) mit
  32-Bit-Referenz-BusyBox (`BB_EXTRA_CFLAGS="-m32 -msse2 -mfpmath=sse"`):
  grün. Ohne SSE-Flags liefert das 32-Bit-Referenzbinary x87-Rundung und
  ein Float-Test weicht in der letzten Stelle ab (Referenzartefakt).
- `scripts/build-test-busybox.sh` akzeptiert `BB_EXTRA_CFLAGS` und
  `BB_EXTRA_LDFLAGS` für ein 32-Bit-Referenzbinary.

## Bekannte Abweichung auf 32-Bit (nicht behoben)

BusyBox 1.36.1 (OpenWrt 23.05/24.10) berechnet `int()` als `(long long)`
(`editors/awk.c`, `R_d = (long long)L_d`), also auf jeder Architektur mit
64 Bit. Der Port speichert diese Werte in Go-`int` (32 Bit auf 32-Bit-
Zielen). Betroffen sind nur Beträge ≥ 2^31, z. B. `ATTR_WIN=1e12`,
extreme Idle-Schwellen oder Poll-Fenster; dort rechnet Go auf 32-Bit anders
als das Shell-Original. Der frühere Kommentar „native int width matches
32-bit ABIs“ war falsch und ist korrigiert. Fünf Paritätstests
(`skipUnlessGoIntIs64Bit`) werden auf 32-Bit übersprungen, nicht still
bestanden. Eine echte Korrektur bräuchte int64 durch Poll-/Ring-Logik und ist
nicht erfolgt.

Weiterhin nicht ausgeführt: OpenWrt-SDK-/IPK-Build, Live-Capture, Router-/
NSS-Tests, Läufe auf echter ARM-/MIPS-Hardware.
