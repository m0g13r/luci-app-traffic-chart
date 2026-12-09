# Paritätsmatrix Go228 – WAN-Token-Validierung

| Originalverhalten | Go228-Portierung | Nachweis |
|---|---|---|
| `add_wan_iface` akzeptiert jede nicht-leere Zeichenfolge aus `[A-Za-z0-9._@-]` | `validWANDeviceName()` bildet die Zeichenklasse ohne zusätzliche Längenbegrenzung ab | BusyBox-Differentialfall mit 82-Zeichen-Token |
| `wan_dev`-Loop ruft Ubus auch für Tokens auf, die `add_wan_iface` ablehnt | Ubus-Lookup ist von der Aufnahme in die WAN-Menge getrennt | Ubus-Integration mit `invalid/name` |
| Ubus-Statusgeräte werden durch `add_wan_iface` validiert | `device` und `l3_device` werden shell-getrennt und mit `validWANDeviceName()` geprüft | BusyBox-Word-Splitting-Test; Runtime-Ubus-Test |
| Kernel-Interface-Prüfungen behalten ihre eigene Grenze | `validIfaceName()` bleibt für rtnetlink-/Kernel-Interface-Pfade bestehen | bestehende WLAN-/Route-/Adress-Tests |

Nicht abgenommen: vollständige Projekttestsuite, Live-OpenWrt-Ubus/netifd und
Gesamtsystem-1:1-Parität.
