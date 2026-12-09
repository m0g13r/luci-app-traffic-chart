# Go228 – WAN-Token-Validierung folgt `add_wan_iface`

## Abweichungen

Das Shell-Original validiert WAN-Tokens mit:

```sh
case "$1" in ''|*[!A-Za-z0-9._@-]*) return ;; esac
```

Diese Prüfung kennt keine 64-Zeichen-Grenze. Der Go-Port verwendete zuvor
`validIfaceName()`, das zusätzlich bei 64 Bytes begrenzt. Ein längeres, aber
ansonsten erlaubtes WAN-Token wurde damit im Go-Port verworfen.

Ein zweiter Unterschied lag im expliziten `wan_dev`-Loop: Das Shell-Original
ruft `ubus call "network.interface.$w" status` für jedes durch das
Shell-Word-Splitting erzeugte UCI-Token auf – auch dann, wenn
`add_wan_iface "$w"` das Token wegen seiner Zeichen ablehnt. Go hatte die
Ubus-Abfrage bisher in dieselbe `validIfaceName()`-Bedingung eingeschlossen.

## Korrektur

- `validWANDeviceName()` bildet jetzt genau die nicht-leere ASCII-Zeichenklasse
  von `add_wan_iface` ab, ohne zusätzliche Längenbegrenzung.
- WAN-Token aus Default-Routen, Ubus-Status und `wan_dev` werden mit dieser
  Shell-spezifischen Prüfung aufgenommen. `validIfaceName()` bleibt für echte
  Kernel-Interface-Prüfungen an den übrigen Stellen unverändert.
- Der explizite Ubus-Lookup wird für jedes nicht-leere UCI-Token ausgeführt;
  erst die Aufnahme des Tokens in die WAN-Menge wird separat validiert.
- Vor dem Ubus-Lookup werden Token weder Unicode-getrimmt noch mit der
  Kernel-Interface-Längenbegrenzung verworfen.

## Regressionen und Verifikation

- Die BusyBox-Differentialtests für `wan_dev` umfassen nun auch ein erlaubtes
  Token mit 82 Zeichen (länger als die Go-Kernel-Interface-Grenze).
- Der Ubus-Integrationstest prüft einen expliziten Namen `invalid/name`, den
  das Shell-Original trotz Ablehnung als WAN-Token an Ubus übergibt. Die
  zurückgelieferte lange Runtime-Device-ID wird anschließend ausgeschlossen.
- Die sechs zuvor roten Regressionstests, der Ubus-/WAN-Test und der
  120-Seed-Differentialtest für `trafficchart-v6prefixes` bestehen gemeinsam.

Die vollständige Projekttestsuite, reale OpenWrt-Ubus-/netifd-Laufzeit und
Hardwaretests sind weiterhin nicht abgeschlossen; vollständige funktionale
1:1-Systemparität ist damit nicht nachgewiesen.
