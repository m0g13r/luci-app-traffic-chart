# Go343 – Z39.50 und FastCGI

Go343 schließt zwei in Go339 ausdrücklich offene nDPI-4.14-/FastCGI-Pfade:

- Z39.50: PDU-Tag, Sequenz-Typen/-Längen und mindestens sechs gültige
  Sequenzen; bidirektionaler Paketzustand über TCP/210.
- FastCGI: Version 1, Record-Typ 1-11, deklarierte Content- und Paddinglänge.
  `PARAMS`-Records extrahieren `SCRIPT_URL`, `HTTP_HOST`, `HTTP_ACCEPT`,
  `HTTP_USER_AGENT`, `SERVER_SOFTWARE` und `REQUEST_METHOD`. Die Felder
  werden in beiden dpi.map-Tuple-Richtungen persistiert und als
  `fastcgi_*`-Flow-JSON-Felder ausgegeben. Ein begrenzter Extra-Callback prüft
  bis zu fünf Folgepakete; fehlerhafte PARAMS setzen `NDPI_MALFORMED_PACKET`.

IDs:
- Z39.50: Netify 287, nDPI 260
- FastCGI: Netify 308, nDPI 310

Ergänzt wurden Forward-/Reverse-Mapping, Policy-Selektoren und die
IPv4-/IPv6-Capturekandidaten TCP/210 und TCP/9000.

Der FastCGI-Metadatenparser bildet einzelne vollständige PARAMS-Records ab;
allgemeine Stream-Reassembly sowie Metadatenfelder außerhalb der sechs
exportierten PARAMS-Werte bleiben offen.
