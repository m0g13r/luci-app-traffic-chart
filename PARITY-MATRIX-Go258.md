# PARITY-MATRIX-Go258

| Shell-/Systemverhalten | Go258-Portierung | Nachweis / Grenze |
|---|---|---|
| Ein sichtbarer Domain-/SNI-Hostname kann ueber die V2Fly-Tabelle einer App zugeordnet werden | Native Go-Regelauflösung ohne Netifyd; DNS und SNI verwenden dieselbe Regelprioritaet | `TestNativeAppRulesUseSharedV2FlyPrecedence`, `TestPollUsesNativeDomainRulesForSNIAppWithoutNetify` |
| Ein konkretes Netify-DPI-Label soll nicht durch eine schwächere Domain-Heuristik ersetzt werden | Konkrete Netify-Labels bleiben vorrangig; native Regeln fuellen fehlende/generische Labels | `TestNetifySpecificDPIAppStillOverridesNativeDomainRule` |
| App-Erkennung kann ohne DNS-Namenaufzeichnung weiterlaufen | AF_PACKET-/SNI-Capture startet bei `apps=1` oder `dns_names=1`; DNS-Decoder bleibt aus, wenn `dns_names=0` | `TestLoadCaptureConfigEnablesSNIOnlyModeForNativeApps`, `TestOpenWrtInitStartsNativeCaptureWithoutNetify` |
| Die V2Fly-Datenbank muss fuer die App-Namensauflösung verfügbar sein | Updater-/Runtime-Verzeichnis startet bei App-Namen oder DNS-Namen | `TestPrepareServiceCreatesRuntimeDirectoryForNativeAppsOnly`, OpenWrt-Init-E2E |
| Netifyd liefert optionale zusätzliche DPI-App-Namen | Start des Netify-Readers nur bei vorhandener Installation/Socket; native Go-Erkennung bleibt ohne Netifyd aktiv | `TestPrepareServiceKeepsNativeAppsWhenNetifyUnavailable`, `TestOpenWrtInitStartsNativeCaptureWithoutNetify` |
| Datenbank-Refresh darf keine halbfertigen Regelgenerationen sichtbar machen | Vollständige Datei wird gelesen und erst nach erfolgreicher Pruefung atomar publiziert; Cache wird generationsgebunden invalidiert | `TestNativeAppRulesRefreshAtomicallyAfterDomainDatabaseUpdate` |

## Nicht abgedeckte Erkennungsfaelle in Go258

| Fall | Status |
|---|---|
| QUIC Initial / HTTP/3 nativ entschluesseln und SNI/Host extrahieren | Noch nicht implementiert |
| JA3/JA4/TLS-Fingerprint-App-Signaturen | Noch nicht implementiert |
| Allgemeine DPI-Protokollsignaturen fuer App-Namen ohne Domainregel | Noch nicht implementiert |
| ECH, DoH/DoT, IP-only und mehrdeutige CDN-Verbindungen | Nicht immer eindeutig erkennbar; Netify kann optional ergaenzen |

Go258 ist der erste native App-Namensschritt und macht Netifyd optional, aber
belegt noch keine vollstaendige funktionale 1:1-Paritaet der Netify-Erkennung
oder des Gesamtsystems. Details: `CHANGES-Go258.md`.
