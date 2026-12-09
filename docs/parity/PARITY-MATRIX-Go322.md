# Paritaetsmatrix Go322 – IRC-Credentials

| Bereich | Go322-Stand | Grenze / Nachweis |
|---|---|---|
| IRC-USER-Risiko | nDPI-4.6-Trigger portiert | Candidate-Kommandos plus case-sensitives `USER ` im Payload; C-String endet am ersten NUL |
| IRC-Command-State | Initiale Stage 0/1/2/3 portiert | Drei passende Kommando-Payloads; generisches TCP, kein Portzwang |
| IRC-Zeilenheuristik | Sieben `:`-Praefixzeilen portiert | CRLF und LF-only werden im begrenzten Anfangsfenster gezaehlt |
| Risiko vor Klassifizierung | Flow-stateful erhalten | Ein `USER`-Hinweis kann vor IRC-Klassifizierung auftreten; Risiko wird bei spaeterer Klassifizierung bidirektional persistiert |
| Dissektor-Konkurrenz | Regression korrigiert | IRC-Risk-Setzen short-circuited nicht FTP-/Mail-Erkennung auf demselben Paket |
| IDs / `dpi.map` | Netify 65 / nDPI 65; Risk-Bit bidirektional | Registry, Policy, Flowstate und Tuple-Persistenz getestet |
| IRC-Gesamtdissektor | Teilweise | SSL-Fast-Detection, Web-IRC, vollstaendige DCC-/Nachrichten-Erkennung und weitere IRC-Dissektorpfade fehlen |
| SQLi / PCRE-RCE | Offen | Vollstaendige LibInjection-SQLi-Fingerprintdatenbank und optionale PCRE-Regeln fehlen; keine Regex-Naeherung als Paritaet ausgegeben |
| HTTP-Credentials | Teilweise | Authorization Basic/Digest vorhanden; password-Formfelder und Credential-Feldexport offen |
| OpenWrt | Runtime-Paketversion `316`; keine neuen Runtime-Pakete | Rezeptpruefung und SDK-Skript-Mock; echter SDK-/IPK-Build und Hardwaretest nicht bestaetigt |
| Verifikation | Fokussiert | Fokussierte IRC-/FTP-Mail-/Native-DPI-/RSH-/Telnet-Regressionen sowie build und vet erfolgreich; Vollsuite und paketweite Testkompilierung nicht bestaetigt |

Vollstaendige funktionale 1:1-Paritaet ist weiterhin nicht erreicht.
