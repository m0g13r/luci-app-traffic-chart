# Go379 – nDPI-4.6 Web-IRC-POST-Dissektion

Go379 portiert den bislang fehlenden Web-IRC-Sonderpfad aus
`src/lib/protocols/irc.c` in die native Go-DPI-Engine.

## Portierungsänderungen

- Erkennt die Web-IRC-Anbahnung nur bei einem TCP-Payload mit exakt `POST ` am
  Anfang und einem vollständigen Request-Line-CRLF. Der Request-Line-Text wird
  case-sensitiv auf `irc.` geprüft.
- Berücksichtigt zusätzlich einen geparsten `Referer`-Header; dessen Headername
  wird wie beim nDPI-Zeilenparser ASCII-case-insensitiv behandelt, der
  `irc.`-Marker bleibt case-sensitiv.
- Übernimmt den gemeinsamen IRC-Flowzustand `ircStage`: Ein gültiger Web-IRC-
  Marker setzt Stufe 1. Das gilt auch, wenn zunächst nur die Request-Line
  eintrifft und Header/Body in späteren Paketen folgen.
- Erkennt beide nDPI-4.6-Formvarianten:
  - Body beginnt mit `interface=` (mehr als 10 Bytes) und enthält eine der
    Feldformen `Nick=`, `nick=`, `Nickname=`, `nickname=`, `NickName=` oder
    `nickName=`.
  - Body beginnt mit `item=` (mehr als 5 Bytes) und enthält das
    case-sensitive Feld `cmd=`.
- Der Formfeld-Scan läuft über den gesamten aktuellen Payload, wie die
  upstream-Helfer `ndpi_check_for_Nickname()` und `ndpi_check_for_cmd()`.
  Passwort-/Formwerte werden weder gespeichert noch exportiert.
- Der Web-IRC-Pfad bleibt aktiv, wenn die HTTP-Dissektion den Flow zuvor schon
  als HTTP klassifiziert hat. Ein später eintreffender Body kann den Flow zu
  IRC hochstufen; beide Richtungen der `dpi.map` werden aktualisiert.
- Der nDPI-Flow-Paket-Counter wird bei Payload-Folgepaketen nach der ersten
  Protokollklassifizierung weitergeführt. Dadurch greift auch für den
  Web-IRC-Sonderpfad die IRC-Abbruchgrenze nach Paket 10.

## Gezielte Abnahme

- Web-IRC-POST mit Marker in Request-Line und `interface=`/`Nick=`.
- Web-IRC-POST mit Marker im `Referer` und `item=`/`cmd=`.
- Marker-/Formfeld-Case-Sensitivity und Negativfälle.
- Request-Line und POST-Body in getrennten TCP-Paketen.
- HTTP-Flow wird durch das spätere Web-IRC-Body-Paket zu IRC umklassifiziert;
  beide Tuple-Richtungen erhalten die IRC-Zuordnung.
- IRC-Plaintext-Credential-Regressionen bleiben erfolgreich.
- Es wurde **kein Routertest und keine Routerinstallation** ausgeführt.

## Verbleibende Grenzen

- Der HTTP-POST-Sonderpfad spiegelt die packetbezogene nDPI-4.6-Erkennung. Eine
  eigenständige Web-IRC-Reassemblierung von Formfeldern über mehrere beliebige
  TCP-Segmente wird nicht ergänzt; der Formmarker muss in einem einzelnen
  Payload-Paket vorliegen.
- nDPI weitere IRC-Eigenschaften (u. a. TLS-Record-Längenheuristik,
  DCC-Transfer-Metadaten und zusätzliche IRC-Kommandodetails) sind davon
  unabhängig und werden nicht als Teil dieses Schritts beansprucht.
