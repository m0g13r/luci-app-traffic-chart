# Go178 – Inbound-SNI-Globalfallback nach `rawrem`

Der BusyBox-AWK-Referenzcode verwendet fuer den globalen SNI-IP-Fallback den
klassifizierten `rawrem`-Endpunkt. Go178 verwendete stattdessen bisher nur die
`server`-Adresse der vor- und nach-NAT-Forward-Tuples. Bei WAN-initiierten
DNAT-Flows ist die fuer die Host-Zeile relevante Remote-Adresse jedoch die
Original-Quelladresse (`f.Src`), nicht die Zieladresse dieser Forward-Tuples.
Dadurch blieb ein Teil des Inbound-Traffics in Go unter der IP-Adresse, obwohl
`trafficchart-agg` ihn mit dem eindeutigen globalen SNI-Namen zusammenfasste.

`resolveLabels()` uebergibt jetzt denselben klassifizierten Remote-Key an den
SNI-Lookup. Der globale Fallback prueft diesen `rawrem`-Schluessel; exakte
4-Tuple- und Client/Server-Paar-Lookups fuer Original- und uebersetzte
Forward-Tuples bleiben unveraendert. `resolveSNI()` leitet den Remote-Endpunkt
bei direkter Verwendung ebenfalls aus der Verkehrsrichtung ab.

Der Differentialtest hatte zusaetzlich einen Test-Fixture-Fehler: `t.TempDir()`
uebernahm den Subtestnamen mit Klammern in den Dateipfad, den das nicht an allen
Stellen quotierte Original-Shellskript verwendete. Der BusyBox-Lauf endete
wiederholt mit Shell-Syntaxfehlern, bevor die Paritaet verglichen wurde. Die
extern verwendeten Testverzeichnisse verwenden nun shell-sichere
`os.MkdirTemp()`-Praefixe.

## Verifikation

- `TestAggregatorSeedInboundFlowSNIFallbacksMatchShippedTrafficchartAggUnderBusyBox`: bestanden, alle vier Subtests (globaler Fallback, mehrdeutiger Server-IP-Fallback, abgelaufener SNI-Eintrag, uebersetztes Inbound-Tuple).
- `TestAggregatorSeedSNIAndDNSPrioritiesMatchShippedTrafficchartAggUnderBusyBox`: bestanden, alle vier Seeds.
- Neun gezielte SNI-Regressionstests: bestanden.
- Derselbe Neuner-Testfilter mit `-race`: bestanden.
- `go vet ./...`: bestanden.
- Ein breiter Sammelfilter fuer SNI-/Tuple-Tests ueberschritt das aeussere Zeitlimit und wird nicht als bestanden ausgewiesen.
- Keine Aussage ueber die vollstaendige `go test ./...`-Suite oder reale OpenWrt-/NSS-/PPE-Hardwareparitaet.
