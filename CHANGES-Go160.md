# Go160 – Proxy-vflow registriert Geräte erst bei positivem Byte-Delta

Go160 korrigiert den Geräte-Lifecycle für LAN→Router-Services und transparente
REDIRECT/DNAT-Proxy-Flows anhand des unveränderten `trafficchart-agg`.

## Ursache und Korrektur

Die Aufrufstelle `classifyProxyService()` lag vor der Conntrack-Delta-Berechnung.
Die Funktion rief `deviceIdentity()` auf; dieses führt über `capDeviceKey()` zu
`noteDevice()` und damit zur Aufnahme in `dseen`. Dadurch konnte bereits der
Warm-up-Poll mit vier Nulldeltas ein Gerät registrieren. Zusätzlich legte der
Proxy-Zweig mit `ensureLiveDevice()` eine leere Live-Zeile an. Der FASTPATH-Hit
für einen zuvor idle erkannten Proxy-Flow wiederholte das Anlegen.

Die AWK-Referenz behandelt `vflow` separat: `dev_key()` wird nur innerhalb von
`if (d1 > 0 || d2 > 0)` aufgerufen. Ein reines Paket-Delta reicht nicht. Go
ermittelt die Geräteidentität jetzt erst in genau diesem Byte-Delta-Zweig.
`classifyProxyService()` erkennt den Flow ohne `deviceIdentity()` und ohne
`dseen`-/IPv6-unresolved-Nebenwirkung. Die FASTPATH-Abkürzung erzeugt keine
Proxy-Gerätezeile. Die Proxy-Erkennung läuft außerdem vor der normalen
LAN→WAN-Klassifizierung, damit ein transparenter Redirect nicht vorher schon
`deviceIdentity()` ausführt.

Ein transparenter Redirect ist nur dann `vflow`, wenn sein Listener die
Attributions-Portregel erfüllt. Bei einem ausgeschlossenen Listener bleibt er
wie im Original normaler LAN→WAN-Verkehr. Direkte LAN→Router-Verbindungen
bleiben unabhängig von der Attributions-Portfreigabe `vflow`; die Freigabe
steuert dort nur die Aufnahme in den Attribution-Pool.

## Regressionen und Differentialnachweis

- `TestProxyServiceWarmupAndIdlePollsDoNotRegisterDevice`: FASTPATH an/aus,
  Warm-up-Poll, Idle-Poll, Paket-only-Delta und erster positiver Byte-Delta.
- `TestAggregatorSeedProxyWarmupZeroDeltaMatchesShippedTrafficchartAgg`:
  mehrpoliger Vergleich von `apps`, `devices`, `hosts` und `flows` gegen das
  ausgelieferte `trafficchart-agg` unter BusyBox mit `ATTR_TOTALS=0`.
- `TestRouterProxyAttributionUsesSkipPortsAndTransparentRedirect`: reine
  Klassifizierung ohne vorzeitige Geräte-Registrierung sowie Fallback für
  ausgeschlossene transparente Listener.

## Verifikation

Bestanden: gezielte Proxy-/Attributions-Testgruppe, der neue BusyBox-End-to-End-
Differentialtest, `go vet ./...`, fokussierte Race-Tests der Proxy- und
Warm-up-Regressionen, `make verify-layout` sowie
`sh -n` für die OpenWrt-Startadapter. Statische Linux-Cross-Builds für amd64
und arm64 waren erfolgreich; der zusätzliche armv7-Build überschritt das
äußere 180-Sekunden-Limit. Sowohl `go test -short -p 1 ./...` als auch der
ungekürzte serielle Gesamtlauf `go test -p 1 ./...` überschritten das äußere
300-Sekunden-Limit und werden deshalb nicht als bestanden ausgewiesen. Keine OpenWrt-/NSS-Hardwaretests durchgeführt.

Go160 schließt die hier beschriebene vflow-Geräte-Lifecycle-Abweichung; eine
vollständige funktionale 1:1-Parität des Gesamtprojekts ist weiterhin nicht
belegt. Siehe die offenen Punkte in `CHANGES-Go159.md` und `PARITY-MATRIX.md`.
