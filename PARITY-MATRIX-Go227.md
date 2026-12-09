# Paritätsmatrix Go227 – Runtime-WAN-Device-Tokens

| Originalverhalten | Go227-Portierung | Nachweis |
|---|---|---|
| `jsonfilter`-Felder werden in `for d in $(...)` expandiert | `l3_device` und `device` werden mit `shellFields()` nach Default-IFS zerlegt | `TestAddRuntimeNetworkDevicesUsesShellDefaultIFSWordSplitting` gegen BusyBox |
| Nur Space, Tab und Newline sind Default-IFS-Trenner | CR und NBSP/NEL bleiben im Token | BusyBox-Differentialtest |
| Jedes Token durchläuft `add_wan_iface` | jedes Token wird einzeln mit `validIfaceName()` geprüft und in die WAN-Menge übernommen | BusyBox-Differentialtest; bestehender Invalid-Device-Test |

Nicht abgenommen: volle Projekttestsuite, echte OpenWrt-Ubus-/netifd-Laufzeit
und Gesamtparität des Systems.
