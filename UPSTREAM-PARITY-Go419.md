# Upstream-Parität Go419 – TLS-Key-Share-Risikoprüfung

Go419 portiert die dokumentierte Semantik der aktuellen nDPI-Entwicklungszweig-Risikokennung `NDPI_NON_PQC_FLOW` für TLS 1.3 in den nativen Go-DPI-Pfad.

Die Entscheidung ist bewusst evidenzbasiert: Ein ClientHello muss dem Flow zugeordnet sein; erst ein sichtbares finales TLS-1.3-ServerHello mit gültiger `key_share`-Extension liefert die ausgehandelte Gruppe. Ein ClientHello-Angebot allein reicht nicht. Ein Server-only-Trace, ein HelloRetryRequest, ein unvollständiger Handshake oder ein ServerHello ohne sichtbare Key-Share ergibt keinen Befund. Alle drei von RFC 10024 standardisierten ML-KEM-Hybridgruppen werden als post-quantum eingestuft.

Die Erkennung wird für TCP/TLS umgesetzt. Es wird keine vollständige nDPI- oder Netify-Agent-Parität behauptet. Insbesondere bleiben andere Protokolldissektoren, weitere nDPI-Risiken, PCRE-Regeln und die versionsspezifische Netify-v5-Risk-Zuordnung außerhalb dieses Go419-Schritts.

Versionsabgrenzung: `NDPI_NON_PQC_FLOW` ist im aktuellen nDPI-Entwicklungszweig dokumentiert und im aktuellen Risikokatalog aufgeführt, aber nicht Teil des veröffentlichten nDPI-6.0-Enums. Das Bit wird als nachgelagerte Erweiterung geführt; die 6.0-Risikobits davor bleiben unverändert.
