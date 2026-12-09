# Go358 – EpicGames/RTP-Erkennung

Der nDPI-4.14-Handshake-Zustand für EpicGames wird auf UDP verfolgt. Ein
gültiger erster Request und eine passende Antwort aus der Gegenrichtung
verhindern, dass derselbe Flow anschließend fälschlich als RTP bestätigt wird.
Ungültige Kandidaten werden nach dem nDPI-Paketbudget ausgeschlossen.

Der Netify-Protokollkatalog führt EpicGames nicht mit einer Protokoll-ID;
deshalb wird hier keine Netify-ID geraten oder ein EpicGames-Flow ausgegeben.
Portiert ist ausschließlich der Zustandsanteil, der die RTP-Fehlerkennung
verhindert. Fokustests decken Handshake, Ausschlüsse und RTP-Aufschub ab.
