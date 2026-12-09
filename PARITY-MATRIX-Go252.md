# PARITY-MATRIX-Go252

| Shell-Verhalten | Go252-Portierung | Nachweis |
|---|---|---|
| Automatische DNS-Resolver werden aus DHCP-Option 6, `option:dns-server` und odhcpd-`dns` gewonnen | Bestehende Go-Konfiguration wird weiter verwendet; zusätzlich werden die rohen Diagnosewerte separat ermittelt | `TestDHCPResolverDiscoveryMatchesShippedUCIShowAWK`; `TestDHCPResolverAnnouncementMatchesShippedUCIShowAWK` |
| Diagnose verwendet die rohe UCI-/AWK-Token-Schreibweise | Keine IP-Normalisierung im Diagnosepfad; IPv6-Schreibweise und Groß-/Kleinschreibung bleiben erhalten | `TestDHCPResolverAnnouncementMatchesShippedUCIShowAWK` |
| `sort -u` sortiert und dedupliziert | `sort.Strings` plus Deduplizierung in byteweiser Reihenfolge | AWK-Differentialtest |
| `0.0.0.0` aus DHCP-Option 6 wird verworfen; DNS-Listen folgen deren eigenem Filter | Filterbedingungen sind getrennt nachgebildet | AWK-Differentialtest |
| Nichtleere automatische Liste erzeugt `logger -t trafficchart`-Meldung | Tag, Text, Reihenfolge und abschließendes Leerzeichen bleiben erhalten; Fehler sind best-effort | `TestLoadConfigLogsAutomaticallyAnnouncedDHCPResolvers` |
| `DNS_AUTO_RESOLVERS=0` | Keine Discovery und keine Startdiagnose | `TestLoadConfigDoesNotLogDHCPResolversWhenDetectionDisabled` |
| Vollständige 1:1-Parität des Gesamtsystems | Nicht belegt | SDK-/Hardware-/Lizenz- und weitere Differential-Gates bleiben offen |
