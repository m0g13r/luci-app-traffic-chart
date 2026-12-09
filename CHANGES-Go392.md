# Go392 – SCTP: TSN-Umordnung und Retransmissions

## Problem

Der Diameter-über-SCTP-Reassembler (Go365) verwarf eine Teilnachricht bei jeder
Abweichung der erwarteten TSN. Retransmissionen (doppelte TSN) und leichte
Umordnung kommen in realen Captures vor und führten zu verlorenen Erkennungen.

## Änderung (`native_dpi_sctp.go`)

- **Retransmissionen:** Ein bereits verbrauchtes Fragment (TSN < erwartete TSN,
  aber ≥ Begin-TSN) wird ignoriert; ein erneut gesendetes B-Fragment der
  laufenden Nachricht ersetzt sie nicht mehr.
- **Umordnung:** Fragmente mit TSN-Lücke werden begrenzt gehalten
  (`nativeDPIMaxSCTPPendingFragments = 16`, Byte-Limit wie bisher 4096 über
  Daten + gehaltene Fragmente) und beim Schließen der Lücke zusammengesetzt.
- TSN-Vergleiche in Serial-Number-Arithmetik (Wrap bei 2^32).
- Unverändert verworfen: Fragment älter als Begin-TSN, Lücke > 16, abweichende
  Stream-ID/PPID/U-Bit/Stream-Sequenz, Überschreiten des Byte-Limits.
  TTL-/Speicherbegrenzung der Zustände bleibt (`last` wird bei gehaltenen
  Fragmenten fortgeschrieben).
- Sicherheitsaussage unverändert: eine Nachricht mit offener Lücke wird nie
  vorzeitig als Diameter klassifiziert.

## Tests

- Neu: `native_dpi_go391_sctp_test.go` (Datei behält den Namen der Entwicklungs-
  phase): Umordnung (E vor M), Retransmission von B/M, Umordnung über den
  TSN-Wrap, Lücken-/Älter-als-Begin-/Byte-Limit-Grenzen.
- Angepasst: Go365-Test „TSN gap“ erwartet nun einen gehaltenen Zustand statt
  Verwerfen (weiterhin keine Klassifikation).

## Grenzen

Weiterhin offen: Association-Zustand (INIT/INIT-ACK/COOKIE, Verification-Tag-
Lebenszyklus), SACK-Semantik, I-DATA (RFC 8260), Umordnung des B-Fragments
selbst (B muss zuerst gesehen werden). Keine vollständige SCTP-/nDPI-Parität.
Kein Router-/SDK-Test.

## Abnahme

`gofmt` sauber, `go vet` sauber. `go test ./...` mit `CGO_ENABLED=0`:
amd64 (Referenz-BusyBox 1.36.1) und `GOARCH=386` (32-Bit-Referenz-BusyBox)
jeweils grün. Nicht gefahren: `-race`, OpenWrt-SDK-Build, Live-Capture,
Router-/Hardwaretests.
