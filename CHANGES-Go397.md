# Go397 – SCTP Association Setup und Extension Negotiation

## Ergänzt

- SCTP INIT (Chunk 1) und INIT-ACK (Chunk 2) werden strukturell dekodiert:
  Initiate Tag, Advertised Receiver Window, Outbound-/Inbound-Stream-Anzahl,
  Initial TSN und begrenzte Parameter-TLVs.
- INIT-ACK wird ohne eine nichtleere State-Cookie-Parameterangabe abgewiesen;
  INIT darf keine State-Cookie-Angabe enthalten. Doppelte State-Cookie- und
  Supported-Extensions-Parameter werden zurückgewiesen.
- Der Supported-Extensions-Parameter (Typ `0x8008`, RFC 5061) wird je
  Paket-/Endpoint-Richtung erfasst. I-DATA (64) und I-FORWARD-TSN (194) gelten
  erst dann als ausgehandelt, wenn beide beobachteten INIT-Richtungen die
  jeweiligen Chunk-Typen anbieten.
- DATA/I-DATA- und FORWARD-TSN/I-FORWARD-TSN-Paarungen werden nur dann strikt
  validiert, wenn beide INIT-Angebote vorliegen. Bei Midstream-Captures bleibt
  die Erkennung best-effort, statt unbekannte Negotiation als Ablehnung zu
  interpretieren.
- Initiate Tags werden richtungsgebunden im Association-Paar gespeichert.
  INIT muss Verification Tag 0 verwenden; INIT-ACK muss den Initiate Tag der
  Gegenseite verwenden. COOKIE-ECHO/COOKIE-ACK sowie normale Folgepakete werden
  gegen bekannte Peer-Tags geprüft.
- COOKIE-ECHO muss am Anfang eines gebündelten Pakets stehen; COOKIE-ACK ebenso.
  Beobachtete COOKIE-ECHO-/COOKIE-ACK-Paare markieren den Association-Aufbau
  als abgeschlossen, ohne eine echte TCB-State-Machine vorzutäuschen.
- Gültig getaggte ABORT- und SHUTDOWN-COMPLETE-Chunks löschen den beobachteten
  Association-Kontext sowie zugehörige DATA-/I-DATA-/RE-CONFIG-Reassembly.
- Association-State ist auf 2048 Tupel begrenzt und läuft nach 10 Minuten ab.
  Veraltete oder neu gestartete Associations vermischen keine alten Message-
  Kontexte mit neuen Initiate Tags.
- Ergänzte Regressionstestfälle: INIT/INIT-ACK/COOKIE-Handshake, Tag-Prüfung,
  ausgehandelte I-DATA-Paarung, fehlerhafte/bündelte INITs und ABORT-Cleanup.
  Tests wurden entsprechend der bisherigen Arbeitsvorgabe nicht ausgeführt.
- `VERSION`, OpenWrt-`PKG_VERSION`, Verifikationsscript und Dokumentation sind
  auf Go397 synchronisiert.

## Grenzen

- Der State-Cookie-Inhalt wird nicht entschlüsselt oder per MAC geprüft; COOKIE-
  ECHO kann daher nicht kryptographisch authentifiziert werden. Erfasst wird nur
  der beobachtete Setup-Ablauf und die dazugehörige Verification-Tag-Konsistenz.
- Kein vollständiger SCTP-TCB/State-Graph: keine vollständige Simultaneous-Open-
  und Tie-Tag-Semantik, keine Neustart-/Cookie-Replay-Validierung, keine RTO- oder
  Retransmission-Timer, kein SACK-/Cumulative-TSN-/Congestion-/Receive-Window-
  State, keine vollständige Deferred-Reset-Verarbeitung.
- Multihoming und mehrere IP-Adressen pro Association werden nicht modelliert;
  der DPI-Association-Key ist weiterhin das beobachtete IP-/Port-Endpunktepaar.
- INIT-/INIT-ACK-Parameter werden für die hier relevanten Felder ausgewertet;
  unbekannte optionale/obligatorische Parameter lösen keine vollständige
  SCTP-ERROR-/ABORT-Protokollreaktion aus.
- Bei Mitschnitten ohne beobachteten Handshake bleiben Tag- und Extension-
  Verifikation unbekannt. Die DPI kann dann weiterhin Payload best-effort
  klassifizieren; das ist keine Aussage über die Protokollkonformität des Peers.
- Keine vollständige nDPI-/Netify-Agent-1:1-Parität.

## Nicht ausgeführt

Keine Go-Tests oder Builds, kein `go vet`, keine `-race`-Ausführung, kein
OpenWrt-SDK-/IPK-Build, kein privilegierter Live-Capture und keine
Routerinstallation/-tests. Ausgeführt wurden Quellbearbeitung, `gofmt`,
Versions-/Dokumentationsabgleich sowie ZIP- und SHA-256-Prüfung.
