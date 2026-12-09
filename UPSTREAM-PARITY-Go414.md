# Upstream-Abgleich: nDPI 6.0 und Netify Agent v5 (Go414)

Stand des Upstream-Vergleichs: 4. Dezember 2026.

## nDPI 6.0

Das Projekt nutzt keinen `libndpi`-Link. Der Go-Code ist ein eigenständiger,
CGO-freier Dissector mit ausgewählten portierten und nDPI-inspirierten Regeln
aus älteren nDPI-Ständen, vor allem 4.14 und 4.6. Das ist nicht mit der
aktuellen nDPI-Implementierung gleichzusetzen.

Der Upstream-Changelog für nDPI 6.0 (August 2026) führt unter anderem
allgemeine JSON-/MsgPack-Erkennung, Unterklassifizierung von GitHub Copilot,
Packages und Actions, YouTube Kids, SBE, Iris und libp2p auf. Außerdem nennt er
flexiblere Fingerprints, statische USDT-Probes, Slow-DoS-Erkennung und das
Laden externer Dissectoren aus Shared Libraries. Diese Funktionen sind nicht
als vollständiger Funktionsumfang in Traffic Chart vorhanden.

| Feature | Traffic Chart Go414 | nDPI 6.0 |
|---|---|---|
| Klassische TCP/UDP-Protokolle | Umfangreiche ausgewählte Go-Dissectors | Breiter upstream Dissector-Katalog |
| TLS/SNI | ClientHello/SNI-Parsing und Flow-Korrelation | TLS-Erkennung plus aktuelle Fingerprint-Funktionen |
| QUIC | Authentifizierter Initial-Parse und SNI-Korrelation | Umfangreichere QUIC- und Fingerprint-Logik |
| Protocol stack | Interne Flow-/Master-Labels in bestehenden Teilpfaden | Explizite mehrstufige Protocol-Stack-Unterstützung |
| JSON / MsgPack generic | Kein allgemeiner nDPI-6.0-äquivalenter Parser | In 6.0 hinzugefügt |
| Risikoerkennung | Ausgewählte portierte Risikoregeln | Umfangreicher Risk Engine / Slow-DoS-Erkennung |
| Out-of-tree Dissector | Nicht vorhanden | Laden aus Shared Libraries in 6.0 |
| Fingerprints | Ausgewählte SSH/TLS-Metadaten | Weiterentwickelte nDPI-Fingerprint-Unterstützung |

Die Lizenzbedingungen von nDPI 6.0 wurden laut Upstream ebenfalls geändert.
Eine Übernahme des aktuellen Codes wäre daher keine rein technische
Copy-and-paste-Änderung; Lizenz- und Verteilungsfolgen müssen vor einer
Integration geprüft werden.

## Netify Agent v5

Netify trennt Protokollklassifizierung und dynamische App-Definitionen.
Protokolle sind im Agent kompiliert; Anwendungsdefinitionen werden über
Signaturdateien zur Laufzeit aktualisiert. Der offizielle v5-Dokumentationsstand
nennt `/etc/netifyd/netify-apps.dat` als Community-Anwendungsdatei und erlaubt
die Community-Liste zur Nutzung. Als Beispiel nennt Netify für die Community
199 Apps, 3.374 Domains, 783 Netze und 26 Soft-Dissectors; die v5-CLI-Doku
beschreibt die Community-Liste als auf rund 200 Top-Anwendungen begrenzt,
während kommerzielle Listen deutlich mehr als 2.000 Apps enthalten können.

Traffic Chart Go414:

- findet den Community-Dateipfad, wenn Netify Agent auf demselben Gerät
  installiert ist;
- priorisiert eine explizit über `netify_apps_file` oder
  `NETIFY_APPS_FILE` gesetzte Datei;
- behält den alten Traffic-Chart-Dateipfad als Migrationsfallback;
- liest den bekannten `app`/`dom`/`net`/`xfm`/`nsd`-Textdatensatzkern, dessen
  Implementierung aus Netify Agent 4.5.13 abgeleitet wurde;
- führt den unterstützten Teil der dekodierten `nsd`-Ausdrücke über den Laufzeitpfad `matchSoftDissector` / `evaluateNetifySoftDissectorExpression` aus; vollständige v5-Operator- und Datensatzkompatibilität bleibt ungeprüft;
- implementiert nicht das vollständige v5-Category-, Intelligence-, Overlay-,
  API-Update-, PLM- und Agent-Lifecycle-Verhalten.

Es lag kein echtes Netify-Agent-v5-`netify-apps.dat` aus einer installierten
Agent-Instanz im gelieferten Projekt. Deshalb wurde der Pfadselektor mit
Testdateien geprüft, aber keine Aussage getroffen, dass jede v5-Signatur und
jeder v5-Datensatz mit diesem Parser identisch verarbeitet wird.

## Fazit

Go414 behebt konkrete Datenpfadfehler im All-Port-Modus und findet die
Community-Signaturdatei am dokumentierten Agent-Pfad. Es erreicht damit noch
keine 1:1-Erkennung zu nDPI 6.0 oder Netify Agent v5. Der nächste echte
Paritätsschritt wäre ein versionsgebundener Import der vollständigen
nDPI-Dissector-Suite bzw. ein valider Test mit einer realen, rechtmäßig
verfügbaren Netify-v5-Signaturdatei samt Parser-/`nsd`-Kompatibilitätstests gegen einen echten aktuellen v5-Datensatz.

## Upstream-Quellen

- nDPI 6.0 Release und Changelog: https://github.com/ntop/nDPI/releases
- nDPI 6.0 Changelog: https://github.com/ntop/nDPI/blob/dev/CHANGELOG.md
- Netify Agent v5 Signature Updates: https://www.netify.ai/documentation/agent/v5/configuration/signature-updates
- Netify Agent v5 CLI / App- und Protokoll-Unterscheidung: https://www.netify.ai/documentation/agent/v5/interaction/cli
- Netify Agent v5 File Layout: https://www.netify.ai/documentation/agent/v5/configuration/file-layout
