# Go381 – mehrzeilige IRC-Kommandoerkennung aus nDPI 4.6

Go381 portiert den bislang fehlenden Mehrzeilen-Sonderfall aus
`ndpi_search_irc_tcp()` in `src/lib/protocols/irc.c`. Nach einem gültigen
Kommando am Payload-Anfang kann ein zweites vollständiges `NICK `- oder
`USER `-Kommando in derselben TCP-Payload IRC sofort klassifizieren.

## Implementierung

- Die bestehende nDPI-Kandidatenprüfung und Credential-Risikoprüfung laufen
  unverändert zuerst. Anschließend wird die normale IRC-Stage fortgeschrieben.
- Wenn die zweite geparste Zeile mit `NICK ` oder `USER ` beginnt und länger
  als vier Bytes ist, setzt der Flow `ircStage=3` und wird sofort als `IRC`
  zurückgegeben. Ein `USER `-Treffer behält dabei das bereits berechnete
  Clear-Text-Credentials-Risikobit.
- Endet das Paket mit CRLF, verwendet der Port ausschließlich CRLF als
  Zeilentrenner, entsprechend `ndpi_parse_packet_line_info()`. In diesem Modus
  wird ein einzelnes LF innerhalb des Pakets nicht als Zeilengrenze gewertet.
- Endet das Paket mit LF ohne CR, folgt die Implementierung dem
  LF-toleranten `ndpi_parse_packet_line_info_any()` und entfernt ein CR direkt
  vor einem LF aus der Zeilenlänge.
- Die vorhandene Drei-Kommando-Stage, die sieben `:`-Präfixzeilen und der
  verschlüsselte IRC-Längen-Fast-Detektor bleiben unverändert.

## Quellabgleich und Abnahme

Referenz ist nDPI 4.6 `src/lib/protocols/irc.c` (`ndpi_search_irc_tcp()`)
und `src/lib/ndpi_main.c` (`ndpi_parse_packet_line_info()` sowie
`ndpi_parse_packet_line_info_any()`).

Die Regressionen decken ab:

- zwei vollständige CRLF-Zeilen mit `PING` gefolgt von `NICK`;
- zwei vollständige LF-only-Zeilen mit `PING` gefolgt von `USER`, einschließlich
  des Clear-Text-Credentials-Risikobits;
- gemischte Trennung `LF` gefolgt von `CRLF`, die im strikten CRLF-Modus nicht
  irrtümlich als zwei Zeilen anerkannt wird.

Der DCC-SEND/CHAT-Abschnitt im nDPI-4.6-IRC-Dissektor schreibt an dieser Stelle
lediglich Debug-/Info-Logs. Er setzt weder Protokollmetadaten noch einen
DCC-spezifischen Flowzustand; dieser Schritt ergänzt daher keine erfundenen
DCC-Felder in `dpi.map`.

Es wurde kein Router getestet oder verändert. Der OpenWrt-Paketstand wird auf
Go381 angehoben; die Paketdefinition wird statisch geprüft und ist kein
SDK-/IPK-Build.
