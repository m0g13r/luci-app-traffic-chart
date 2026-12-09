# Go391 – BusyBox-`int()` exakt in 64 Bit (32-Bit-Abweichung behoben)

Behebt die in `CHANGES-Go390.md` dokumentierte Abweichung auf 32-Bit-Zielen.

## Ursache

BusyBox 1.36.1 berechnet awk-`int()` als `(long long)` auf jeder Architektur.
Der Port hielt das Ergebnis in Go-`int` (32 Bit auf 386/ARM/MIPS-32). Beträge
≥ 2^31 (z. B. `ATTR_WIN=1e12`, extreme Idle-Schwellen, Poll-Fenster) rechneten
dort anders als das Shell-Original.

## Änderung

- `busyBoxAWKInt` liefert jetzt `int64` mit exakter BusyBox-Semantik: Abschneiden
  gegen null; NaN, ±Inf und Werte außerhalb von int64 ergeben `INT64_MIN`.
  Auf 64-Bit-Zielen ist das Verhalten bitgleich zu Go390.
- Neuer Helfer `clampInt64ToInt` sättigt nur dort auf die Plattform-`int`-Breite,
  wo der Wert tatsächlich in einem Go-`int` abgelegt wird (Ringgrößen,
  Poll-Zähler, `AttrMaxApps`/`AttrMaxDevices`). Vorzeichen und
  „≤ 0 = unbegrenzt“-Entscheidungen bleiben erhalten; Zähler ≥ 2^31 sind
  praktisch nicht erreichbar (Poll-Zähler bräuchten Jahrhunderte).
- Angepasst: `awkInt`, `awkPollCount` (int64-Arithmetik, Überlaufschutz),
  `calibrationPollCount`, `unRatePollCount`, `rateRingSize`, `rateLag`,
  `unRateLag`, Poll-Scheduler (Schritt-/Wartesekunden als int64).
- Tests: `skipUnlessGoIntIs64Bit` entfernt; alle fünf bisher auf 32-Bit
  übersprungenen Paritätstests laufen jetzt auf `GOARCH=386` gegen die
  32-Bit-Referenz-BusyBox. Erwartungen für in `int` gespeicherte Zähler
  vergleichen gegen `clampInt64ToInt(Referenzwert)`; `busyBoxAWKInt` wird direkt
  gegen BusyBox-`int()` geprüft.

## Abnahme

- `gofmt`, `go vet` für amd64 und 386: sauber.
- `go test ./...` amd64 (`CGO_ENABLED=0`, Referenz-BusyBox 1.36.1): grün.
- `GOARCH=386 CGO_ENABLED=0 go test ./...` (32-Bit-Referenz-BusyBox mit
  `-m32 -msse2 -mfpmath=sse`): grün, ohne die früheren 32-Bit-Skips.
- Nicht gefahren: `-race`.

## Grenzen

Nicht ausgeführt: OpenWrt-SDK-/IPK-Build, Live-Capture, Router-/NSS-Tests,
echte ARM-/MIPS-Hardware. Alle übrigen Punkte aus
`PORTIERUNGS-AUDIT-Go388.md` („Weiterhin offen“) bleiben unverändert offen;
vollständige Agent-/nDPI-Parität wird nicht behauptet.
