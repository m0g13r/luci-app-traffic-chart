# Go167 – `sync_track()`-Initialisierung und Wi-Fi-Stationsgenerationen

Go167 gleicht den Initialisierungszustand der adaptiven Rate-Fenster-Erkennung
an `trafficchart-agg::sync_track()` an. Das AWK-Original aktualisiert bei
jedem Poll zuerst `gd_ct`/`gd_tc`; wenn `have_tc` falsch ist, setzt es
`gd_init=0` und beendet die Offload-Erkennung fuer diesen Poll. Der erste
vollstaendige RX/TX-Poll danach dient ausschliesslich dazu, `gd_init` und die
Snapshots neu zu setzen. Er darf noch keinen `gd_zrun` beginnen.

Go hatte `updateAdaptiveRateWindow()` bisher ausschliesslich auf gepaarten
TC-Samples aufgerufen. Nach einem partiellen Sample konnte deshalb der erste
wieder vollstaendige Poll bereits als NSS-/ECM-stale bewertet und das
Ratenfenster zu frueh erweitert werden. `rateSyncInitialized` bildet jetzt
`gd_init` nach:

- erster vollstaendiger Poll nach Start: nur initialisieren;
- partieller oder fehlender gepaarter TC-Sample: `gd_init` wieder loeschen;
- erster vollstaendiger Poll nach einer Luecke: nur neu initialisieren;
- folgende vollstaendige Polls: Stale-Run/-Gap wie `sync_track()` auswerten;
- `Reset()` setzt `gd_init`, `gd_zrun`, `gd_gap` und das effektive Fenster
  entsprechend `hist_reset()` zurueck.

Ein BusyBox-AWK-Differentialtest extrahiert und fuehrt die echte
`sync_track()`-Funktion aus. Er vergleicht Start, partielle RX-only-Probe,
ersten und zweiten vollstaendigen Poll sowie die Reinitialisierung nach
History-Reset:

- `TestAdaptiveRateSyncInitializationMatchesBusyBoxAWKAfterPartialAndReset`
- `TestAdaptiveWindowChangeAppliesAfterCurrentTCRateLikeAWK`

Zusaetzlich sichert
`TestWiFiStationGenerationLifecycleMatchesBusyBoxAWK` die Stationslebenszyklen
Poll-fuer-Poll gegen die unveraenderte `wifi_pass()`-Funktion ab: erstmalige
Counter-Baseline, Station verlaesst AP, erfolgreicher leerer Sample, fehl-
geschlagener Dump (aktive Menge und Baselines bleiben erhalten), Rejoin mit
hoeherem Counter, Counter-Reset mit Rueckfall auf den aktuellen Wert sowie
`hist_reset()` bei erhaltenem `wifi_prev[]`/`wifi_cur[]`.

## Verifikation

Bestanden:

- `go test ./internal/traffic -run '(TC|History|WiFi|Wifi|Reset|Link|UnRate|Unaccounted|Calibration|Adaptive|RateSync|RateLag)' -count=1`;
- derselbe fokussierte Paketfilter mit `-race`;
- die beiden neuen BusyBox-AWK-Differentialtests und die bestehende
  adaptive-window Regression;
- `go test ./cmd/trafficchartd -count=1`;
- `go vet ./...`;
- `make verify-layout` und `sh -n ../openwrt/trafficchart`.

Noch nicht abgeschlossen: der vollstaendige `internal/traffic`-Gesamtlauf und
die gesamte Projekt-Test-/Race-Suite. Reale OpenWrt-/Qualcomm-NSS-/Wi-Fi-
Treiberhardware ist hier nicht verfuegbar. Go167 belegt keine vollstaendige
funktionale 1:1-Paritaet des Gesamtsystems.
