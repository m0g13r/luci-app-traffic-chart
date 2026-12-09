# Paritaetsmatrix Go318 – Klartext-Credential-Risiken

| Bereich | Status | Nachweis / Grenze |
|---|---|---|
| FTP `USER` | Portiert | Case-sensitives Payload-Praefix ohne CRLF-Pflicht; `PASS` allein setzt dieses Risiko nicht. |
| POP3 `USER` / `PASS` | Portiert | Payload-Laenge > 4; Vier-Byte-Praefix ASCII-case-insensitive; CRLF nicht erforderlich. |
| IMAP `LOGIN` | Portiert | Getaggtes LOGIN mit Username; optionaler numerischer Message-Sequence-Praefix; CRLF erforderlich. |
| SMTP `AUTH PLAIN` | Portiert | Exakte nDPI-4.6-Schleife ab Byte 1: letzter NUL-Offset bestimmt `user_len`; nichtleerer Wert setzt Risiko. Kein erstes NUL erforderlich; `auth_done` auch nach leerer/ungueltiger Nutzlast. |
| SMTP `AUTH LOGIN` | Portiert | Username-/Passwortzeile werden flow-stateful verfolgt; `334` und `535` aendern den Client-State nicht; nach Passwort endet die Extra-Credential-Analyse. |
| TCP-Reassembly | Vorhandenen Pfad verwendet | IMAP/SMTP werten nur CRLF-abgeschlossene Payloads aus; FTP/POP3 pruefen die von nDPI verwendeten Praefixe auch ohne CRLF. Umfang bleibt auf konfigurierte/erkannte Control-Ports begrenzt. |
| Extra-Paket-Fenster | Portiert | SMTP: max. 12 bis `auth_done`; POP3: max. 7 bis Passwort; FTP: Packet-Counter bis 8; IMAP: 8-Paket-Erkennungsfenster. |
| Richtungssemantik | Portiert | Kein gemeinsamer Richtungsfilter (wie in den nDPI-4.6-Payload-Parsern); Syntax und SMTP-Auth-State entscheiden. Normale `334`-/`535`-Zeilen triggern nicht. |
| `dpi.map` | Verifiziert | Risiko-Bit wird in beiden Tuple-Richtungen gespeichert, auch wenn SMTP-LOGIN erst in spaeteren Paketen vollstaendig ist. |
| Credential-Extraktion | Nicht portiert | Username/Passwort werden nicht in Flow-JSON oder `dpi.map` ausgegeben. |
| HTTP-Query-XSS/SQLi | Nicht implementiert | LibInjection-Abhaengigkeit/Port fehlt; Regex-Heuristik waere keine 1:1-Paritaet. |
| PCRE-RCE / weitere Risiken | Offen | Separate Semantik- und Abhaengigkeitsportierung erforderlich. |
| OpenWrt | Verifiziert | Paketversion `312`; `verify-openwrt-package.sh` und SDK-Skript-Mock 24.10.6 erfolgreich; kein echter IPK-/Hardwaretest. |
| Build / Vet / Testkompilierung | Verifiziert | `go build ./...`, `go vet ./...`, `go test ./internal/traffic -run '^$'` erfolgreich. |
| Fokussierte Regressionen | Verifiziert | Mail-Regeln, bidirektionales `dpi.map`, Mail-Parser, HTTP-Cleartext-Risk und Risk-Bitmap-Tests erfolgreich. |
| Vollstaendige Testsuite | Nicht bestaetigt | `go test ./... -count=1` ueberschritt 300 Sekunden und wurde vom Laufzeitlimit beendet. |
| Hardware | Nicht getestet | Kein Router-/Live-Kernel-Test ausgefuehrt. |
