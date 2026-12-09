# Go340 – nDPI-4.6-TLS-Risiken: Uncommon ALPN, Suspicious Extension, Weak Cipher

Drei TLS-Risiken, die in `ndpi_risks.go` definiert waren, aber von keinem
Dissector gesetzt wurden, sind portiert (Regeln aus nDPI 4.6 `tls.c`,
`ndpi_main.c`, `ndpi_utils.c`, eigenstaendig umgesetzt, kein C-Code uebernommen).

- `TLS_UNCOMMON_ALPN` (ClientHello): Die angebotenen ALPN-Eintraege werden mit
  `,` in einen 256-Byte-Puffer verbunden (ein Eintrag nur, solange
  `len+eintrag+1 < 255`, danach Abbruch); jedes Token muss "ueblich" sein. Die
  Pruefung ist wie in nDPI eine Aho-Corasick-Suche, also ein
  **Teilstring-Treffer ohne Gross-/Kleinschreibung** (`xh2y`, `sftp` zaehlen als
  ueblich). Ein leeres Token ist unueblich. Nur die erste ALPN-Extension zaehlt.
- `TLS_SUSPICIOUS_EXTENSION` (ClientHello): Extension-ID > 59 ausser 65281 muss
  auf der Allowlist von `checkExtensions()` stehen (ESNI, NPN, ALPS, Channel ID,
  QUIC-Parameter, GREASE, einige Gruppen-/Cipher-IDs); die DTLS-only-IDs 53/54
  sind in TLS/QUIC verdaechtig. GREASE zaehlt nie.
- `TLS_WEAK_CIPHER` (ServerHello): die 16 Cipher aus `ndpi_is_safe_ssl_cipher()`
  (3 "insecure" RC4, 13 "weak" RSA-Kex/3DES/SEED/IDEA/Camellia). Das Risiko
  wird wie die ClientHello-Risiken auf beiden Tuple-Richtungen veroeffentlicht.

Geaenderte Dateien: neu `ndpi_tls_risks.go`; `tls_fingerprint.go` (zwei
skalare Felder im Fingerprint), `ndpi_risks.go`, `native_dpi.go`.

Folgeaenderung eines bestehenden Tests: Eine ClientHello mit ECH-Extension
(0xfe0d) erhaelt nach nDPI 4.6 zusaetzlich `TLS_SUSPICIOUS_EXTENSION`, weil 65037
nicht auf der Allowlist steht; der Testfall erwartet das jetzt.

Tests (`ndpi_tls_risks_test.go`): ALPN-Substring-Semantik, Puffergrenze,
Extension-Allowlist, Cipher-Menge (neun IDs gegen `crypto/tls`-Konstanten, genau
16 schwache), ClientHello-Risiko-Bits inkl. GREASE/zweiter ALPN-Extension und
ein Ende-zu-Ende-Test, dass ein schwacher Cipher beide Tuple-Richtungen erreicht.

Verifikation dieses Laufs: gofmt, `go vet` (amd64, arm, arm64, mipsle), Fokuslauf
ueber TLS/DPI/SNI/Fingerprint/JA3/JA4/QUIC/Risk/ALPN bestanden. Nicht
ausgefuehrt: vollstaendige Suite, Race-Lauf.

Nicht portiert (weiterhin ohne Dissector): `TLS_FATAL_ALERT` und die
Zertifikatsgruppe (self-signed, abgelaufen, Name-Mismatch, Validity zu lang, laeuft
bald ab). QUIC-ServerHello wertet den Cipher nicht aus. Die Randfaelle "extension
length exceeds remaining packet" setzen in nDPI ein Risiko und parsen weiter; Go
verwirft eine solche ClientHello.
