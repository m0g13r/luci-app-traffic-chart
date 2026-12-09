# Go212 – Persistenz: Verifikation des geoeffneten Quelldeskriptors

Go212 portiert eine bislang fehlende Sicherheits- und Verhaltensschranke aus
`trafficchart-persist-exec::open_source_fd()`. Das Shell-Original berechnet
`SRC_CANON` vor dem Öffnen, oeffnet die Quelle genau einmal auf FD 4 und prueft
anschliessend mit `verify_fd 4 "$SRC_CANON"`, ob `/proc/$$/fd/4` weiterhin
auf exakt diesen kanonischen Pfad zeigt und ein regulaeres File ist.

Der Go-Port hatte zwar `O_NOFOLLOW` und eine `Stat()`-Pruefung auf ein regulaeres
File, berechnete den kanonischen Pfad aber erst nach dem Oeffnen und verglich
den geoeffneten Deskriptor nicht mit dem zuvor validierten Pfad. Ein regulaeres
File, das waehrend dieses Fensters unter demselben Namen ausgetauscht wurde,
konnte deshalb akzeptiert werden.

`openSourceFile()` loest den Pfad jetzt vor `syscall.Open()` auf. Danach
prueft `verifyOpenedSourcePath()` den Link `/proc/self/fd/N` wie das Original
auf exakt denselben kanonischen Pfad, verlangt ein regulaeres File und
verifiziert zusaetzlich mit `os.SameFile()` die Inode-Identitaet. Ist
`/proc/self/fd` nicht verfuegbar, schlaegt die Operation wie das Shell-Original
fail-closed fehl. Der bereits geoeffnete Deskriptor bleibt die einzige Quelle
fuer den anschliessenden Copy-Vorgang.

Neue Regressionstests:

- `TestPersistSourceDescriptorMustMatchPrevalidatedPath`: ein nach dem Oeffnen
  atomar ersetzter Dateiname wird gegen den alten Descriptor abgelehnt.
- `TestPersistSourceDescriptorRejectsRemovedValidatedPath`: ein geloeschter
  Validierungspfad wird trotz weiterhin offenem Descriptor abgelehnt.
- `TestPersistSourceDescriptorRequiresProcFDDirectory`: fehlendes
  `/proc/self/fd` wird fail-closed behandelt.

Die bestehende `TestRunPersistMatchesShippedPersistExec`-Matrix unter
BusyBox-`sh` besteht weiterhin, einschliesslich relativer Quellen,
Parent-Symlinks, Append-/Replace-Faellen, Symlink-/FIFO-/Directory-Abwehr und
exakter Resultatbaum-/Modusvergleiche.

## Verifikation Go212

Bestanden:

- `go test ./internal/traffic -run 'Persist|Persistence' -count=1 -timeout=180s`
  einschliesslich Shell-vs.-Go-Differentialmatrix.
- Derselbe Persistenzfilter mit `-race`.
- `go test -p 1 ./... -run '^$' -count=1 -timeout=180s` (alle Pakete
  kompilieren).
- `go vet ./...` und `go build ./...`.
- Statische CGO-freie Cross-Builds: Linux amd64, arm64, armv7 und MIPSLE-softfloat.
- `make verify-layout` und `sh -n ../openwrt/trafficchart`.

Nicht abgeschlossen: `go test -p 1 ./... -count=1 -timeout=240s` wurde durch
das aeussere Ausfuehrungslimit nach fuenf Minuten beendet; `cmd/trafficchartd`
war bereits erfolgreich, der Abschluss des grossen `internal/traffic`-Pakets
wurde nicht erreicht. Es wird daher kein vollstaendiger Projekttestlauf
behauptet. Reale OpenWrt-/NSS-/PPE-Hardware und tatsaechliche Wechseldatentraeger-
Mount-/Unmount-Zeitfenster wurden ebenfalls nicht validiert.

Go212 schliesst eine konkrete Quell-FD-Identitaetsabweichung im Persistenzpfad.
Es ist ein weiterer Paritaetsschritt, keine vollstaendige funktionale
1:1-Systemabnahme.
