# Paritaetsmatrix Go321 – Telnet-Credentials

| Bereich | Go321-Stand | Grenze / Nachweis |
|---|---|---|
| Telnet-Erkennung | nDPI-4.6-IAC-Heuristik und Dreistufen-State portiert | Generischer TCP-Dissector; kein TCP/23-Portzwang |
| Erkennungsfenster | Payload-Paketzaehler und nDPI-Schwellen portiert | Ohne IAC-Fortschritt Ausschluss ab Paket sechs, mit Teilfortschritt ab Paket zwoelf |
| IAC-Validierung | Byte-Pruefung portiert | Prefix `[FF, FA-FE, option<0x28]`; weitere IAC-Sequenzen byteweise validiert |
| Username-Prompt | `login:`-Praefix portiert | ASCII-case-insensitive; Payloadlaenge muss groesser als 6 Bytes sein |
| Password-Prompt | `password:`-Praefix portiert | ASCII-case-insensitive; Payloadlaenge muss groesser als 9 Bytes sein |
| Credential-State | Clientrichtung, 32-Byte-Puffer, ASCII-Normalisierung und CR-Trigger portiert | Username- und Password-Callback-Semantik getrennt; Username allein beendet Callback nicht |
| Extra-Pakete | nDPI-Callback-Fenster bis 64 Payload-Pakete | Adapter-Timeout bleibt auf 8 Sekunden begrenzt |
| Risiko | `CLEAR_TEXT_CREDENTIALS` bei Username- und abgeschlossenem Passwortpfad | Risiko wird in beide Tuple-Richtungen persistiert; keine Credential-Feld-Exporte |
| Netify-/nDPI-IDs | Netify 77 / nDPI 77 | Registry, Reverse-Mapping und Protokollpolicy getestet |
| IRC-Risikozustand | Aktiv und flow-weit akkumuliert | Ein fruehes `USER`-Risiko blockiert keine portgebundene Klassifikation wie FTP; IRC-Risiko bleibt bis zur Klassifikation erhalten |
| SQLi / PCRE-RCE | Offen | nDPI-eingebettete LibInjection-3.9.2-Fingerprintdatenbank und optionale PCRE-Regeln fehlen |
| HTTP-Credentials | Teilweise | Authorization Basic/Digest vorhanden; password-Formfelder und Extraktion offen |
| OpenWrt | Paketversion 315 | Rezeptpruefung und SDK-Mock; echter SDK-/IPK-Build und Hardwaretest nicht bestaetigt |
| Verifikation | Fokussiert | Telnet-/RSH-/Native-DPI-/Policy-Regressionen, build, vet, Testkompilierung, Rezeptpruefung und SDK-Mock |

Vollstaendige funktionale 1:1-Paritaet ist weiterhin nicht erreicht.
