# Portierungs-Audit Go419

## Ergänzte Paritätslücke

Im vorhandenen TLS-Pfad wurden ClientHello und ServerHello bereits erkannt, die in TLS 1.3 ausgehandelte `key_share`-Gruppe wurde jedoch nicht ausgewertet. Damit fehlte die im aktuellen nDPI-Dev dokumentierte Flow-Risikoprüfung `NDPI_NON_PQC_FLOW`.

Go419 ergänzt die begrenzte Auswertung von ServerHello-Extension 51, TLS-1.3-Versionsauswahl und dem festen HelloRetryRequest-Random. Die endgültige Key-Share-Gruppe wird nur dann gewertet, wenn der native DPI-Flow bereits ein gültiges ClientHello aufgenommen hat. Der Risk-Bit wird in `nativeDPITLSExtraFlowState` und im bidirektionalen Flow-Datensatz weitergegeben.

## Sicherheits- und Paritätsgrenzen

- Die drei standardisierten RFC-10024-ML-KEM-Hybride werden als PQ eingestuft.
- Ein HelloRetryRequest wird nicht als endgültige Gruppen-Aushandlung behandelt und beendet die Extra-Packet-Prüfung nicht.
- Fehlende oder fehlerhafte Key-Share-Daten führen nicht zu einer geratenen Gruppenkennung.
- Die Risikokennung hat keine verifizierte Netify-Risk-ID; Mapping bleibt `None`.
- Dies ist aktuelle nDPI-Dev-Parität und nicht Teil des veröffentlichten 6.0-Risk-Enums.

## Tests

Gezielte Parser-, Risikologik-, HRR- und bidirektionale Flow-Regressionen: **bestanden** (`go test ./internal/traffic -run 'Test(TLSNonPQCFlowRiskRequiresVisibleTLS13KeyShare|TLSServerHelloKeyShareParserDistinguishesHRR|NativeDPINonPQCFlowRiskIsPublishedOnBothDirections|NativeDPIHelloRetryRequestDoesNotCompleteTLSRiskInspection|TLSServerHelloFingerprint)' -count=1`).

Ein vollständiger `go test ./... -count=1 -timeout=180s` wurde in dieser Umgebung begonnen, aber vom externen Ausführungszeitlimit beendet; er wird für Go419 daher **nicht** als bestanden gewertet. `go build ./...`, `go vet ./...` und der statische Linux/ARMv7-EABI5-Cross-Build sind für Go419 **bestanden**. Compile-only aller Testpakete (`go test ./... -run '^$'`), die beiden OpenWrt-Paket-/Abhängigkeits-Verifierskripte und der SDK-Wrapper-Mocktest sind ebenfalls **bestanden**. Ein echter OpenWrt-SDK-/IPK-Build wurde nicht ausgeführt und wird nicht als bestanden gewertet.
