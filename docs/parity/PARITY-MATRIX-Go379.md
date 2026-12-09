# Paritätsmatrix Go379 – Web-IRC-HTTP-POST

| nDPI-4.6-Bereich | Go379-Portierung | Noch offen / Grenze |
|---|---|---|
| Web-IRC request trigger | `POST ` am Payload-Anfang; vollständige Request-Line; case-sensitives `irc.` in Request-Line | Nur HTTP/1.x-Textpayload auf dem nativen TCP-Pfad |
| Web-IRC Referer trigger | Geparster `Referer`-Header mit case-sensitivem `irc.`-Marker | Weitere exotische Header-/Zeilenparser-Randfälle differenziell offen |
| `ircStage` | Gemeinsame Stufe 0→1 für Web-IRC und Plain-IRC | Zustand bleibt wie nDPI flowlokal |
| `interface=`-Form | Body >10 Bytes, Body-Prefix `interface=`, Feldname Nick-Varianten im Gesamt-Payload | Der vollständige Formwert wird nicht extrahiert oder exportiert |
| `item=`-Form | Body >5 Bytes, Body-Prefix `item=`, case-sensitives `cmd=` im Gesamt-Payload | Keine mehrsegmentige Formfeld-Reassembly |
| Split headers/body | Request-Line kann Stufe 1 setzen; Body im späteren Payload wird erkannt | Formfelder müssen innerhalb eines Payload-Pakets liegen |
| HTTP → IRC refinement | Späteres Web-IRC-Body-Paket ersetzt HTTP durch IRC und aktualisiert beide Richtungen | Andere HTTP-Unterprotokolle/Upgradepfade bleiben separat |
| Packet counter | Payload-Counter läuft im bereits klassifizierten Flow weiter; IRC-Abbruch nach Paket 10 | Gesamte nDPI Extra-Packet-/Give-up-API bleibt nicht vollständig portiert |
| Verifikation | Gezielte Web-IRC-, HTTP-Flow- und Plain-IRC-Regressionen | Kein Routertest, keine Routerinstallation, keine Hardwareabnahme |

Referenz: `https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/irc.c`
(`ndpi_search_irc_tcp()`, `ndpi_check_for_IRC_traces()`,
`ndpi_check_for_Nickname()`, `ndpi_check_for_cmd()`).
