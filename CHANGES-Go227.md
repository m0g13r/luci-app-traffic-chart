# Go227 – Shell-Word-Splitting der Ubus-Gerätefelder

## Abweichung

`trafficchart-v6prefixes` verwendet:

```sh
for d in $(ubus call ... | jsonfilter -e '@.l3_device' -e '@.device'); do
    add_wan_iface "$d"
done
```

Die beiden `jsonfilter`-Ausgaben durchlaufen damit unquoted command
substitution und Shell-Word-Splitting über das Default-IFS (ASCII Space, Tab,
Newline). `addRuntimeNetworkDevicesFromStatus()` behandelte dagegen jedes
JSON-Feld bislang als genau einen Gerätenamen. Ein Feldwert mit mehreren
Whitespace-separierten Tokens konnte daher im Go-Port einen anderen WAN-Satz
erzeugen.

## Korrektur

Die Go-Seite zerlegt `l3_device` und `device` jetzt über `shellFields()` und
validiert jedes resultierende Token einzeln mit derselben Interface-Allowlist.
CR und Unicode-Whitespace bleiben innerhalb eines Tokens und werden nicht als
Trennzeichen interpretiert; Tokens mit nicht erlaubten Zeichen werden wie im
Shell-Original verworfen.

## Regressionstest

`TestAddRuntimeNetworkDevicesUsesShellDefaultIFSWordSplitting` führt die
entsprechende `for d in $(...)`-Semantik unter BusyBox aus und vergleicht den
resultierenden WAN-Satz mit `addRuntimeNetworkDevicesFromStatus()`. Der Test
deckt Space, Tab, Newline, CR, NBSP und unzulässige Zeichen ab.

## Verifikation

Die gezielten WAN-/Ubus-/IPv6-Tests sowie der 120-Seed-Differentialtest fuer
`trafficchart-v6prefixes` bestehen. `go vet ./...`, `go build ./...`,
`make verify-layout` und beide `node --check`-Aufrufe bestehen nach der
Aenderung. Die vollständige Laufzeittestsuite und reale OpenWrt-Hardwaretests
sind weiterhin nicht abgeschlossen; vollständige Systemparität ist nicht
nachgewiesen.
