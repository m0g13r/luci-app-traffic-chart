# Go363 – TCP-Reassembly, SSH Host-Key Metadata und Netify Flow Events

## Implementiert

- DCE/RPC über TCP kann einen einzelnen v5-PDU auch dann erkennen, wenn dessen
  gemeinsamer Header und Payload über zusammenhängende TCP-Segmente verteilt
  sind. Die vorhandene Stream-Begrenzung bleibt aktiv; nach vollständiger
  PDU-Länge wird der Stream freigegeben.
- XMPP/Jabber und Truphone nutzen den vorhandenen begrenzten TCP-Stream-Puffer.
  XML-Stream-Header und das `im.truphone.com`-Attribut dürfen über mehrere
  zusammenhängende Segmente eintreffen. Der Parser wartet mit der generischen
  XMPP-Klassifizierung bis zum Ende des `stream:stream`-Starttags, damit die
  Truphone-Unterprotokollerkennung nicht durch einen frühen Treffer blockiert
  wird. Stream-TTL, maximale Streamgröße und globale Stream-Anzahl bleiben
  begrenzt.
- SSH parst `SSH_MSG_KEXDH_REPLY` und
  `SSH_MSG_KEX_DH_GEX_REPLY`, validiert die verschachtelten RFC-4251-Strings,
  extrahiert den Host-Key-Algorithmus und Signaturalgorithmus und speichert nur
  einen SHA-256-Fingerprint des öffentlichen Host-Key-Blobs. Rohes Key- und
  Signaturmaterial wird nicht persistiert.
- SSH-Host-Key-Metadaten werden bidirektional in `dpi.map` geschrieben, bei
  späteren DPI-Updates erhalten und in Aggregator-Flow-Zeilen sowie Netify-JSON
  publiziert. Das bestehende 10-Spalten-SSH-dpi.map-Format bleibt lesbar; neue
  Host-Key-Zeilen verwenden das erweiterte Format.
- Der Aggregator lädt `capture_mac.map`, prüft IP-Adressen und MAC-Adressen
  (einschließlich Ausschluss von Multicast-/Null-MACs) und aktualisiert den
  Cache bei Dateimodifikation bzw. Dateilöschung.
- Der optionale `NETIFY_LOCAL_SOCKET`-Pfad wird beim Daemonstart gestartet und
  mit dem Aggregator verbunden. Der Aggregator erzeugt Flow-/Purge-/Status-
  NDJSON-Events. Purges enthalten den zuletzt beobachteten Zeitstempel und
  werden bei einem als verdächtig kurz erkannten Conntrack-Dump unterdrückt.

## Verifikation

- Fokussierte Tests für segmentierte XMPP-/Truphone-Erkennung, SSH-Key-Exchange-
  Fingerprints, bidirektionale `dpi.map`-Metadaten, Capture-MAC-Map-Validierung
  und Netify-NDJSON-Serialisierung bestanden.
- `go test ./... -run '^$'` mit temporärem lokalem LibInjection-API-Stub
  testkompiliert alle Pakete und Test-Binaries. Der Stub ist nicht im Repository
  enthalten und ersetzt keine SQLi-Validierung.
- Der echte Moduldownload für `github.com/corazawaf/libinjection-go` v0.2.2
  konnte ohne Netzwerkzugriff nicht erfolgen. Ein vollständiger Testlauf sowie
  der OpenWrt-Paket-Build mit echtem Modulcache bleiben daher unbestätigt.
- OpenWrt-Paket-/SDK-Mocktests prüfen nur Rezept-/Skript-Orchestrierung; sie
  ersetzen weder einen echten SDK-/IPK-Build noch Router-/Hardwaretests.

## Offene Blocker und Grenzen

- Die gepinnte LibInjection-Version v0.2.2 fällt laut Aikido in den betroffenen
  Bereich AIKIDO-2026-10324 (0.1.0–0.2.3); behoben ab v0.3.0. Upstream v0.3.7
  verlangt Go 1.24.6. Die bestehende Go-1.22-Kompatibilität und die lokale
  Go-1.23.2-Toolchain erlaubten hier keinen getesteten Austausch. Der aktuelle
  Stand darf deshalb nicht als sicherheitsbereinigte SQLi-Portierung gelten.
- Allgemeine 1:1-Parität mit nDPI 4.14 und Netify Agent v5.2 ist weiterhin
  offen: unter anderem DCE/RPC-Reassembly über mehrere RPC-PDUs/Fragmente,
  SCTP-Anwendungs-/Chunk-Analyse, weitere nDPI-Dissektoren, vollständige
  Netify-Plugin-/Agent-Schnittstellen,
  Risiko-/Credential-Metadaten und zusätzliche Flow-Felder.
- Keine echte Router-, AF_PACKET-Live-, NSS- oder OpenWrt-Hardwareabnahme.

Security source: https://intel.aikido.dev/cve/AIKIDO-2026-10324
Upstream fixed release: https://github.com/corazawaf/libinjection-go/releases/tag/v0.3.7
