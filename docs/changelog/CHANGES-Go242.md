# Go242 – NSS-Sysfs-Redirect bytegenau wie Shell-printf

## Gefundene Abweichung

`sqm_prepare_script()` im unveränderten `traffic-chart_original/nss-trafficchart.qos`
führt den Befehl

```sh
printf '%s' "${IFACE}" > /sys/module/nss_ifb/parameters/nss_dev_name
```

aus. Das Shell-Redirect öffnet das Ziel zum Schreiben und Trunkiert es; `printf
'%s'` schreibt den Interface-Namen exakt und hängt **keinen** Zeilenumbruch an.

`setNSSIFBDevice()` öffnete den Sysfs-Parameter bisher nur mit `O_WRONLY` und
schrieb `iface + "\n"`. Damit konnte Go bei einem wiederverwendeten regulären
Test-/Sysfs-Ziel alte Restbytes stehen lassen und übermittelte ein zusätzliches
LF-Byte. Beides wich vom Shell-Befehl ab.

## Korrektur

`setNSSIFBDevice()` öffnet das Ziel jetzt mit `os.O_WRONLY | os.O_TRUNC` und
schreibt ausschließlich `iface`. Die bereits in Go239 angeglichene
Fehlersemantik bleibt unverändert: Modulladefehler sind fatal; Fehler beim
Öffnen des Parameters erzeugen die BusyBox-ash-Redirect-Diagnose, aber keinen
fatalen SQM-Startfehler; Schreibfehler nach erfolgreichem Öffnen bleiben still.

## Differential- und Regressionstest

`TestSetNSSIFBDeviceMatchesPrintfRedirectBytes` liest den tatsächlichen
`printf '%s'`-Befehl aus dem Shell-Original und führt ihn unter BusyBox-ash
gegen eine vorbereitete reguläre Datei aus. Shell- und Go-Ziel enthalten zuvor
absichtlich längere alte Daten. Der Test vergleicht danach die Bytes
bytegenau und stellt sicher, dass nur `eth0.100` ohne Newline oder Restsuffix
übrig bleibt.

## Verifikation Go242

- `go test -json ./... -count=1 -timeout=300s`: PASS, Exitcode 0.
  `internal/traffic`: 178,163 s; insgesamt 2.615 PASS-Ereignisse und 5
  explizite Skips; keine fehlgeschlagenen Assertions.
- `go test ./internal/traffic -run '^Test(NSS|SetNSSIFBDevice)' -race -count=1`:
  PASS.
- `go vet ./...`: PASS.
- `go build ./...`: PASS.
- Statische CGO-freie Linux-Cross-Builds: amd64, arm64, armv7 und
  mipsle/softfloat: PASS.
- `make verify-layout`: PASS.
- `sh -n` für Init- und SQM-Adapter sowie `node --check` für beide LuCI-
  JavaScript-Dateien: PASS.
- OpenWrt-Install-Staging mit `DESTDIR`: PASS; Binärdatei, Init-Skript,
  SQM-Adapter, LuCI-Dateien, ACL/Menu-Metadaten und rpcd-Symlinks geprüft.

Ein vollständiger Race-Lauf der gesamten Suite und reale OpenWrt-/NSS-/PPE-
Hardwaretests bleiben offen. Go242 ist daher ein vollständig normal getesteter
Zwischenstand, keine abgeschlossene Hardware- oder Gesamtparitätsabnahme.
