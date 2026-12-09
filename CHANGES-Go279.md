# Go279 – SNI-Hostname aus dem toleranten `parse_sni()` des Originals

## Abweichung

Go lernte den Hostnamen nur, wenn der strikte Fingerprint-Parser
(`parseTLSClientHelloRecord`, der auch JA3/JA4 liefert) den ganzen ClientHello
akzeptierte. `trafficchart-sni` entscheidet dagegen mit seinem eigenen,
toleranten `parse_sni()`:

- Laengen werden nur gegen die Puffergroesse geprueft (Session-ID, Cipher-Liste,
  Kompression), nicht gegen Record oder Handshake; Lesen hinter dem Ende ergibt 0
  (awk `substr`).
- Die Record-Minorversion wird ignoriert; der Handshake-Typ 1 genuegt.
- Die Extension-Schleife bricht bei `q+elen > end` ab, ueberspringt SNI-Extensions
  mit `elen < 5` und sucht danach weiter; der erste `host_name`-Eintrag einer SNI-
  Extension entscheidet, ein ungueltiger Name beendet den Scan ohne Host.
- Vor dem Namen kommen andere Namenstypen (Laenge ueberspringen); Zeichen ausserhalb
  33..126 verwerfen den Namen; danach `tolower` und `valid_name()`.

Bei beschaedigten, abgeschnittenen oder uebergrossen Laengenfeldern lernte das
Original daher Hosts, die Go verwarf (125 von 129 gemessenen Abweichungen), und
in wenigen Faellen umgekehrt (Go lernte, das Original nicht, bzw. anderer Host).

## Korrigiert (`sni.go`)

- Neu `shippedClientHelloSNI` und `shippedSNIValidName`: wörtliche Uebersetzung von
  `parse_sni()` und `valid_name()`.
- `parseTLSClientHelloSNI` und der TCP-Leser (`processTLSClientHelloPacket`) nehmen
  den Hostnamen daraus. Die JA3/JA4-Fingerprints kommen weiter vom strikten Parser.
  Der Strom wird verworfen, sobald der strikte Parser den Hello akzeptiert oder ein
  Host gelernt wurde.

## Test

Neu: `sni_hello_seed_e2e_parity_test.go`. 40 Seeds x 30 ClientHellos: Session-ID,
Cipher-Listen, Kompression, Erweiterungsreihenfolge, mehrere/duplizierte SNI-
Erweiterungen, andere Namenstypen, falsche Laengenfelder (Record, Handshake,
Extension, Liste, Name), fehlender Extension-Block, Abschneiden, Bit-Flips, Anhang,
gueltige und ungueltige Hostnamen. Das unveraenderte `trafficchart-sni` liest alle
Pakete eines Seeds; der je Verbindung gelernte Host wird mit
`parseTLSClientHelloSNI` verglichen.

## Verifikation

`gofmt`, `go vet` (amd64, arm, mipsle, arm64) sauber; `go test ./...` mit dem vom Repo-Skript
gebauten BusyBox 1.36.1: `internal/traffic` und `cmd/trafficchartd` bestehen, die
BusyBox-Datei ist nach dem Lauf unveraendert.

## Nicht abgedeckt

Der QUIC-Pfad (`parseTLSClientHelloHandshake` fuer CRYPTO-Frames) hat im Original
keine Entsprechung und bleibt streng. TCP-Reassembly, Sequenzspruenge und Eviction
sind in den bestehenden Tests abgedeckt, nicht in diesem Seed-Test. Keine
vollstaendige 1:1-Paritaet behauptet.
