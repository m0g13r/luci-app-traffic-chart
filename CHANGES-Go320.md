# Go320 – nDPI-4.6-RSH-Handshake und Klartext-Credentials

Go320 ergänzt die native TCP-Erkennung um den RSH-Handshake aus nDPI 4.6
und setzt beim erfolgreichen Credential-Handshake das vorhandene
`CLEAR_TEXT_CREDENTIALS`-Risk-Bit. Die Erkennung folgt dem nDPI-Paketzaehler:
`flow.packet_counter` wird nur fuer Pakete mit Payload erhoeht; ein SYN ohne
Payload verbraucht deshalb keinen Handshake-Schritt.

## Portierte Referenzregeln

- RSH laeuft als generischer TCP-Dissector, nicht nur auf TCP/514.
- Payload-Paket 1 muss 2 bis 6 Bytes lang sein; alle Bytes ausser dem letzten
  muessen ASCII-Ziffern sein. Das letzte Byte wird gemaess C-Referenz nicht
  separat validiert; auch dieser scheinbar ungewoehnliche Randfall ist getestet.
- Payload-Paket 2 muss mindestens 3 Bytes lang sein und mit NUL enden. Es
  muessen zwei NUL-getrennte Felder fuer Client- und Server-Benutzername
  vorhanden sein; beide Felder muessen aus druckbarem ASCII (0x20–0x7e)
  bestehen. Der dritte Command-Text wird wie in nDPI 4.6 nicht zusaetzlich auf
  Druckbarkeit geprueft.
- Bei erfolgreichem Handshake wird RSH erkannt und
  `CLEAR_TEXT_CREDENTIALS` gesetzt. Leere Username-Felder bleiben wie in der
  C-Referenz zulaessig, weil der Printable-Buffer-Check fuer Laenge null true
  liefert.
- Der Midstream-Fallback auf Port 514 erkennt nach mehr als fuenf
  Payload-Paketen ein Payload-Paket mit abschliessendem LF als RSH, setzt dabei
  aber kein Credential-Risiko.
- Risiken des erfolgreichen Handshakes werden in `dpi.map` auf beide
  Tuple-Richtungen geschrieben.

## Protokoll-IDs

Die Netify-Anwendungs-ID ist `293`; die nDPI-Dissector-ID ist `294`. Die beiden
IDs werden getrennt in Registry und Reverse-Mapping gefuehrt.

## Verifikation

Erfolgreich: fokussierte RSH-/Native-DPI-/Netify-Regressionen,
`go build ./...`, `go vet ./...`, `go test ./... -run '^$'` (Testkompilierung),
`go/scripts/verify-openwrt-package.sh` und `go/scripts/test-openwrt-sdk-script.sh`.
Der SDK-Mock hat beide IPK-Dateinamen mit Version 314 erzeugt und die
SDK-Feed-Konfiguration wiederhergestellt. Der vollstaendige
`go test ./... -count=1`-Lauf ueberschritt das 300-Sekunden-Zeitlimit und gilt
deshalb als **nicht bestaetigt**, nicht als bestanden. Ein echter
SDK-/Compiler-/IPK-Build und ein Router-/Hardwaretest sind nicht aus einem
Mock ableitbar.

## Grenzen

SQLi-Fingerprinting (Tokenizer, Fingerprint-Blacklist und Whitelist), optionale
PCRE-RCE-Regeln sowie weitere Klartext-Credential-Trigger (insbesondere
Telnet und IRC) bleiben offen. Username-/Password-Metadaten werden weiterhin
nicht extrahiert oder exportiert. Go320 ist ein weiterer Paritaets-Zwischenstand
und beansprucht keine vollstaendige 1:1-Paritaet.

## Referenzen

- nDPI 4.6 `src/lib/protocols/rsh.c`
- nDPI 4.6 `src/lib/ndpi_main.c` (payload-only `packet_counter`)
- nDPI 4.6 `src/include/ndpi_api.h` (`ndpi_isprint`)
- Netify Agent `include/nd-protos.h` (Netify-Protokoll-ID 293)
