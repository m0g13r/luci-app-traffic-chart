# Go214 – Persistenz-Timeout: UCI- und Applet-Parität

Go214 korrigiert drei Verhaltensdetails, die beim Go213-Port des Shell-Timeouts
noch nicht vollstaendig nachgebildet waren. Referenz ist
`traffic-chart_original/trafficchart-agg` zusammen mit
`traffic-chart_original/trafficchart-common`.

## `PERSIST_TIMEOUT` kommt aus `tc_cfg`

Das Original deklariert `tc_cfg PERSIST_TIMEOUT 10 int`. Der effektive Wert
kommt deshalb aus `trafficchart.global.persist_timeout`, sofern kein expliziter
Environment-Override vorliegt. `tc_cfg` validiert UCI-Werte als nichtnegative
Dezimalziffern und normalisiert fuehrende Nullen; ein ungueltiger UCI-Wert
verwendet den Default 10. Explizite Environment-Werte haben Vorrang, auch wenn
sie ungueltig sind; die nachfolgende Shell-Normalisierung faellt dann auf 10
Sekunden zurueck. Werte unter 3 werden auf 3, Werte ueber 120 auf 120 Sekunden
begrenzt.

Go213 hatte `PERSIST_TIMEOUT` faelschlich nur aus `os.Getenv()` gelesen. Go214
verwendet jetzt `typed("PERSIST_TIMEOUT", "persist_timeout", "10", "int")` und
wendet anschliessend dieselbe Shell-Normalisierung an.

## Timeout-Applet ist optional

Das Original setzt `TOUT="timeout $PERSIST_TIMEOUT"` und `TOUT4="timeout 4"`
nur dann, wenn `command -v timeout` erfolgreich ist. Ohne das Applet bleiben
beide Praefixe leer; Storage-Aufrufe laufen dann ohne Zeitlimit. Sind
Persistenzziele konfiguriert, schreibt das Original ausserdem die Meldung

`no timeout applet: a hanging network share could stall the daemon - use a soft mount`

mit `logger -t trafficchart` ins Systemlog und unterdrueckt dessen stderr.

Go214 erkennt `timeout` mit derselben Shell-PATH-Suche wie der RDNS-Port,
einschliesslich leerer PATH-Komponenten und des Shell-Defaults bei nicht
gesetztem PATH. Bei vorhandenem Applet gilt fuer normale Helper-Aufrufe der
konfigurierte Wert und fuer den finalen Flush 4 Sekunden. Bei fehlendem Applet
laeuft der isolierte `trafficchartd persist`-Helper ohne Deadline; die
Warnmeldung wird nur bei konfigurierten Persistenzzielen ausgegeben. Damit wird
keine Timeout-Garantie behauptet, die das Original auf diesem System nicht
hatte.

## Signalverhalten ohne `-k`

Der Originalaufruf lautet `timeout $PERSIST_TIMEOUT ...` und enthaelt keine
`-k KILL_SECS`-Option. BusyBox sendet nach Ablauf SIGTERM und wartet auch dann
auf den Kindprozess, wenn dieser SIGTERM ignoriert; es wird nicht nach einer
kurzen festen Frist kuenstlich SIGKILL gesendet. Go213 hatte eine solche
250-ms-SIGKILL-Eskalation hinzugefuegt. Go214 entfernt sie und behandelt auch
einen Helper, der SIGTERM ignoriert und anschliessend erfolgreich endet, wie
BusyBox-`timeout`.

Der Helper bleibt in beiden Faellen ein eigener Prozess. Ein Userspace-Timeout
kann Linux-D-State-I/O weiterhin nicht aus dem Kernel abbrechen; auch das
Shell-Original kann einen solchen Kernel-Wartezustand nicht erzwingen beenden.

## Neue Tests

- `TestPersistTimeoutConfigMatchesShippedTCCfg`: differenzieller Vergleich mit
  dem originalen `tc_cfg` unter BusyBox fuer UCI-Werte, fuehrende Nullen,
  ungueltige Werte, Min-/Max-Clamps und Environment-Vorrang.
- `TestLoadConfigReadsPersistTimeoutFromUCIUnlessEnvironmentOverrides` und
  `TestLoadConfigReadsPersistTimeoutEnvironmentOverride`: UCI- und
  Environment-Prioritaet in `LoadConfig()`.
- `TestLoadConfigDetectsMissingTimeoutAppletAndLogsWhenTargetsExist` sowie
  `TestLoadConfigRecognizesTimeoutAppletInPATH`: `command -v`-Verzweigung,
  Logger-Tag, Meldung und Applet-Suche.
- `TestMissingTimeoutAppletLeavesHelperUnbounded`: der Helper laeuft bei
  fehlendem Applet ueber den konfigurierten Zeitwert hinaus weiter.
- `TestPersistHelperProcessDoesNotEscalatePastBusyBoxDefaultSIGTERM`: ein
  SIGTERM-ignorierender Helper wird nicht durch ein synthetisches SIGKILL
  nach 250 ms beendet; ein erfolgreicher spaeterer Exit bleibt erfolgreich.
- Bestehende Deadline-, Exitstatus-, Argument-, stdout/stderr- und final-Flush-
  Tests bleiben enthalten.

Go214 schliesst drei nachtraeglich im Original gefundene Paritaetsluecken aus
Go213. Es ist weiterhin keine vollstaendige funktionale 1:1-Systemabnahme.

## Verifikation Go214

Bestanden:

- fokussierte Persistence-Regressionen normal und mit Race Detector;
- BusyBox-Differentialtest gegen `tc_cfg` aus dem unveraenderten
  `trafficchart-common`;
- Testkompilierung aller Pakete (`go test -p 1 ./... -run '^$'`);
- `go vet ./...` und `go build ./...`;
- statische CGO-freie Cross-Builds fuer Linux amd64, arm64, armv7 und
  MIPSLE-softfloat;
- `make verify-layout`, `sh -n ../openwrt/trafficchart` und frisches
  `make install DESTDIR=...`-Staging einschliesslich rpcd- und Domain-Updater-
  Symlinks.

Nicht abgeschlossen: Die vollstaendige `go test ./...`-Laufzeitsuite sowie
reale OpenWrt-/NSS-/PPE-Hardware- und blockierte Netzwerk-Mount-Tests. Die
Build- und fokussierten Testnachweise ersetzen diese Systemabnahme nicht.
