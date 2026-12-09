# Paritätsmatrix Go381 – mehrzeilige IRC-Erkennung

| nDPI-4.6-Bereich | Go381-Portierung | Grenze |
|---|---|---|
| Kandidatenkommando | Bereits vorhandener erster IRC-Kandidat am Payload-Anfang | Keine neue Kandidatenfamilie |
| Mehrzeilenprüfung | Zweite vollständige Zeile `NICK ` oder `USER ` klassifiziert sofort | Erste Zeile muss bereits ein IRC-Kandidat sein |
| CRLF-Parser | `\r\n` trennt Zeilen, wie `ndpi_parse_packet_line_info()` | Reines LF im CRLF-Modus trennt nicht |
| LF-Parser | LF trennt Zeilen, CR vor LF wird aus der Zeilenlänge entfernt | Nur vollständige geparste Zeilen |
| Flow-Stage | Sofortige Erkennung setzt `ircStage=3` | Normale Stage-0/1/2-Regel bleibt bestehen |
| Credential-Risiko | `USER ` bleibt in der vorhandenen case-sensitiven Payloadsuche erfasst | Keine Benutzername-Metadaten im bestehenden DPI-Datenmodell |
| DCC SEND/CHAT | Quellzweig geprüft | nDPI-Zweig schreibt hier nur Logs; keine DCC-Metadatenmutation |
| Testfälle | CRLF-Positivfall, LF-only-Positivfall, Mixed-ending-Negativfall | Gezielte Tests, kein Routertest |

Referenzen: nDPI 4.6 `src/lib/protocols/irc.c` und
`src/lib/ndpi_main.c`.
