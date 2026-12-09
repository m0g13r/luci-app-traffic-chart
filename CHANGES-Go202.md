# Go202 – `get_domain_groups` End-to-End gegen das unveraenderte Original

Go202 liest den vollstaendigen `get_domain_groups`-Block in
`traffic-chart_original/luci.trafficchart` und vergleicht den unveraenderten
BusyBox-Shell-Aufruf mit dem tatsaechlichen Go-RPC-Binary. Der Vergleich laeuft
in einem privaten chroot, damit beide Implementierungen den fest verdrahteten
Originalpfad `/tmp/trafficchart-db/groups` verwenden. Die Testumgebung setzt
absichtlich einen gueltigen, aber falschen `TC_DOMAIN_GROUPS`-Override.

## Gefundene Abweichungen und Korrekturen

1. **Fest verdrahteter Pfad.** Das Shell-Original setzt
   `TC_GROUPS=/tmp/trafficchart-db/groups`; einen `TC_DOMAIN_GROUPS`-Override
   kennt es nicht. Go201 las diesen Override dennoch. Der Go-RPC-Dispatch nutzt
   jetzt ausschliesslich `rpcDomainGroupsPath` mit dem festen Originalpfad.
2. **JSON-Feldreihenfolge und Bytes.** Das Shell-Original baut die Antwort mit
   `printf` als `{"groups":[...],"available":true}` bzw.
   `{"groups":[],"available":false}`. Go201 serialisierte eine Map und gab
   dadurch `available` vor `groups` aus. Go schreibt jetzt die originale
   Feldreihenfolge und exakt ein abschliessendes LF.
3. **Nicht lesbare Pfade.** Alle Fehler beim Oeffnen, die dem Shell-Test
   `[ ! -r "$TC_GROUPS" ]` entsprechen, liefern die feste Antwort mit
   `available:false`, nicht einen Go-spezifischen RPC-Fehler.
4. **Verzeichnis als Gruppenpfad.** Ein lesbares Verzeichnis besteht den
   Shell-`-r`-Test. BusyBox awk meldet beim Lesen `Is a directory`, aber die
   nachfolgenden `sort`-/`awk`-Stufen laufen weiter und liefern eine leere
   Gruppenliste mit `available:true` und Exitstatus 0. Go bildet diesen Fall
   einschliesslich der BusyBox-Diagnose auf stderr nach.
5. **Datensatzsemantik.** Die Filterung bleibt byteorientiert und entspricht
   `awk 'NF && /^category-[a-z0-9-]+$/ { print $0 }'`: Whitespace, CR,
   Unicode-Leerzeichen und andere ungueltige Zeichen werden nicht getrimmt oder
   normalisiert. Doppelte Treffer werden entfernt, danach wird sortiert.
   Auch ein letzter Datensatz ohne abschliessendes LF wird verarbeitet.

## End-to-End-Abdeckung

Neuer Test: `TestRPCDomainGroupsEndToEndMatchesUnmodifiedShell` in
`rpcd_domain_groups_e2e_linux_test.go`. Das unveraenderte Shell-Plugin und das
Go-RPC-Binary laufen mit derselben BusyBox-Applet-Umgebung im chroot. Geprueft
werden:

- fehlende Originaldatei bei gleichzeitig vorhandenem falschem Override;
- gueltige Gruppen, Sortierung, Duplikate, ungueltige Whitespace-/CR-/Unicode-
  Datensaetze und ein letzter Eintrag ohne LF;
- leere, lesbare Datei;
- Verzeichnis statt Datei, einschliesslich stderr-Diagnose und Exitstatus;
- Symlink auf eine lesbare Datei;
- nicht lesbare Datei unter einer unprivilegierten UID;
- defekter Symlink.

Die Unit-Tests `TestRPCDomainGroupsEmptyFileReturnsEmptyArray` und
`TestRPCTDomainGroupsMissing` erwarten jetzt ebenfalls die vom Original
vorgegebene Feldreihenfolge.

## Verifikation Go202

Bestanden:

- `go test ./internal/traffic -run 'TestRPC' -count=1` (einschliesslich
  `get_domain_groups`, `get_domain_status`, `reset_history` und des
  24-Sekunden-Timeouts);
- `go test -race ./internal/traffic -run
  '^TestRPCDomainGroupsEndToEndMatchesUnmodifiedShell$' -count=1`;
- `go test ./cmd/trafficchartd -count=1`;
- Testkompilierung aller Pakete (`go test ./... -run '^$' -count=1`);
- `go vet ./...` und `go build ./...`;
- `make verify-layout`, Shellsyntax und gofmt-Pruefung.

Die vollstaendige `go test ./...`-Suite, Cross-Architektur-Builds und
Hardwaretests wurden in diesem Schritt nicht ausgefuehrt und gelten nicht als
abgenommen. `restart` und `update_domains` sind die naechsten noch offenen
RPC-End-to-End-Bloecke.
