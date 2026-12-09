# Go276 – nDPI-4.6 HTTP-Antwort-Risiken und bidirektionale Flow-Auswertung

Go276 setzt die eigenständige Go-Ersatzimplementierung von Netifyd/nDPI fort. Es wird keine `libndpi`-Bibliothek eingebunden, keine native DPI-Laufzeit verlinkt und kein cgo verwendet. Das Go-Modul bleibt ohne Drittanbieter-Module.

## Neu portierte HTTP-Regeln

Der nDPI-4.6-HTTP-Dissector setzt nicht nur Request-Risiken. Er wertet nach der Request-Klassifikation auch Serverantworten aus. Go276 ergänzt diese Regeln im nativen TCP-Parser:

- HTTP-Statuscodes von 400 bis einschließlich 509 setzen `NDPI_ERROR_CODE_DETECTED`.
- `Server: Apache/x.y.z` setzt `NDPI_HTTP_OBSOLETE_SERVER`, wenn die Version kleiner als 2.4.0 ist.
- `Server: nginx/x.y.z` setzt `NDPI_HTTP_OBSOLETE_SERVER`, wenn die Version kleiner als 1.22.0 ist.
- Unbekannte Serverprodukte und nicht parsebare Versionsangaben erzeugen keinen künstlichen Risikotreffer.
- Die HTTP-Statusvalidierung lehnt wie nDPI 4.6 Werte außerhalb 100–509 ab.

Referenz: [nDPI 4.6 HTTP-Dissector](https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c). Versionserkennung und Risiko-Bitmap sind unabhängig in Go rekonstruiert.

## Flow-Lifecycle

Eine erkannte HTTP-Anfrage beendet nicht mehr die gesamte HTTP-Risikoauswertung für den bidirektionalen Flow. Nach der initialen Klassifikation werden plausible HTTP-Antwortdaten weiterhin begrenzt über den richtungsspezifischen TCP-Reassembler verarbeitet. Neue Antwort-Risiken werden in den Flow-Zustand übernommen und auf beide Richtungs-Tupel der `dpi.map`-Übergabe angewandt. Beliebige Folgepakete werden nicht als Text gescannt; die weitere Verarbeitung erfordert einen HTTP-Prefix oder einen bestehenden Reassembly-Stream.

## Verifikation

- `TestNDPI46HTTPResponseRiskChecks`: **PASS** – Status 400/509, Apache vor/nach 2.4.0, nginx vor/ab 1.22.0, unbekannte Server und ungültige Versionswerte.
- `TestNativeDPIHTTPResponseRisksAccumulateAfterRequestDetection`: **PASS** – Request klassifiziert Flow, spätere 404-/Apache-Antwort fügt Risiken hinzu; beide Tuple-Richtungen erhalten denselben Risk-Bitmap, Netify-Risk-IDs und Flow-Risk-Scores werden geprüft.
- Vorhandene HTTP-Request-, `dpi.map`-Roundtrip- und Flow-Metadaten-Regressionen: **PASS**.
- Fokussierter DPI-/QUIC-/TLS-Regressionslauf: **PASS**.
- Isolierter Race-Lauf für HTTP-Request-/Response-Risiken und Flow-Korrelation: **PASS**. Ein größerer kombinierter Race-Aufruf überschritt zuvor das 300-Sekunden-Zeitlimit und wird nicht als bestanden gewertet.
- `go test ./... -run '^$'`, `go vet ./...`, `go build ./...` und `go mod verify`: **PASS**.
- OpenWrt-Rezept-/Abhängigkeitsprüfung und R7800-SDK-Orchestrierungsmock: **PASS**. Im letzten kombinierten `Build/Prepare`-/`Build/Compile`-Mock liefen Legacy-Go und versioniertes Go durch; der Lauf wurde beim anschließenden ARMv7-Paketbuild durch das 300-Sekunden-Zeitlimit beendet. Der aktuelle ARMv7-Build wurde separat erfolgreich erzeugt. Ein vorheriger vollständiger Mock-Lauf aller drei Layouts war erfolgreich; wegen der Zeitgrenze wird der finale kombinierte Lauf hier nicht als vollständig bestanden eingestuft. Das Mock erzeugt ausdrücklich kein IPK.
- CGO-freie Cross-Builds AMD64, ARM64, ARMv7 und MIPSLE-softfloat: **PASS**; AMD64 `ldd`: „not a dynamic executable“.
- Vollständige `go test ./... -count=1`, echter OpenWrt-SDK/IPK-Build und Hardware-Abnahme bleiben separate offene Gates.

## Abhängigkeitsmodell

Keine Drittanbieter-Go-Module, keine `go.sum`, kein Vendor-Baum, keine cgo-Imports und keine Abhängigkeit von `libndpi` oder `libpcap`. Die Parser nutzen die Go-Standardbibliothek und bauen mit `CGO_ENABLED=0`. Die Zielplattform braucht weiterhin die zum Linux-/OpenWrt-System gehörenden Kernel-Schnittstellen und vorhandenen Dienste.

## Weiterhin offen

Go276 ist keine vollständige nDPI-/Netifyd-1:1-Portierung. Nicht vollständig umgesetzt sind insbesondere die übrigen Protokolldissektoren und deren Signaturen, vollständige URL-/SQLi-/XSS-/RCE-Heuristiken, HTTP-Body-/Credential-Checks, HTTP/2-/HTTP/3-Parsing, DNS-/SSH-/SMB-/TLS-Risikofamilien, Protokollkategorien und -breeds, Risk-/Category-Datenbankverwaltung, nDPI Detection API und das originale Netifyd Plugin-/Capture-/Conntrack-Eventmodell. Die Eigenimplementierung wird schrittweise weiter vervollständigt.
