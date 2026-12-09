# Paritaetsmatrix Go320 – RSH-Credentials

| Bereich | Go320-Stand | Grenze / Nachweis |
|---|---|---|
| RSH-Erkennung | nDPI-4.6-Zwei-Payload-Paket-Handshake portiert | Generischer TCP-Dissector; Port 514 ist nur Midstream-Fallback |
| Paketzaehler | Payload-only | Leere SYN-/ACK-Pakete verbrauchen keinen `flow.packet_counter`-Schritt |
| RSH-Nutzdaten | Erste zwei NUL-getrennte Felder werden ASCII-druckbar geprueft | Command-Text wird wie in nDPI 4.6 nicht zusaetzlich validiert |
| RSH-Risiko | `CLEAR_TEXT_CREDENTIALS` beim erfolgreichen Handshake | Midstream-Port-Fallback setzt kein Credential-Risiko |
| Netify-/nDPI-IDs | Netify 293 / nDPI 294 | Explizit getrennte Registry-/Reverse-Mappings und Policy-Tests |
| DPI-Map | Erfolgreiche Handshake-Risiken in beide Tuple-Richtungen | Bestehendes Mapformat, keine Schema-Aenderung |
| FTP/SMTP/POP3/IMAP | Go318 Credential-Risk-Trigger bleiben erhalten | Keine extrahierten Credential-Metadaten |
| HTTP-Authorization | Go288 Authorization-Risk-Trigger bleiben erhalten | Basic/Digest-Header; Passwort-Formfelder aus nDPI-HTTP noch separat zu pruefen |
| Telnet/IRC | Offen | Telnet Prompt-/Antwort-State und IRC USER-Trigger fehlen |
| HTTP-Query SQLi | Offen | LibInjection-SQLi-Tokenizer, Fingerprint-Datensatz und False-Positive-Whitelist fehlen |
| PCRE-RCE | Offen | Optionale `HAVE_PCRE`-Regeln / Shell-Kommandosignaturen fehlen |
| OpenWrt | Paketversion 314 | Rezeptpruefung und SDK-Mock bestanden; keine neuen Go-/Runtime-Abhaengigkeiten; echter SDK-Build nicht bestaetigt |
| Verifikation | Fokussiert | RSH-/Native-DPI-/Netify-Tests, build, vet, Testkompilierung, Paketpruefung und SDK-Mock bestanden; Vollsuite Timeout |

Vollstaendige funktionale 1:1-Paritaet ist weiterhin nicht erreicht.
