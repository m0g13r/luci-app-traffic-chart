# Go455 – NSS-SQM-Lifecycle auf die OpenWrt-Systemwerkzeuge abgeglichen

Paketversion: `1.2.1-r10`.

## Änderung

Der produktive Go-SQM-Lifecycle verwendet für die verbleibenden Geräte- und
qdisc-Lifecycle-Aufrufe jetzt dieselben Systemwerkzeuge wie
`traffic-chart_original/nss-trafficchart.qos`:

- `ip link add dev nssifb type nss_ifb`
- `ip link set up nssifb` sowie `ip link set dev nssifb down`
- `ip link delete dev nssifb type nss_ifb`
- `tc qdisc del dev <device> root`
- Der Existenztest von `nssifb` prüft wie das Original
  `/sys/devices/virtual/net/nssifb`.

Go steuert weiterhin SQM-Start/Stop, WAN-Wartepfad, NSS-Modul, nftables-Regeln,
Burst-/Queue-Berechnung und die `tc qdisc add`-Parameter. Der Shell-Adapter bleibt
`openwrt/nss-trafficchart.qos`; das Originalskript wird nicht als SQM-Backend
installiert.

## Einordnung

Damit ist auch der letzte direkte rtnetlink-Sonderweg für IFB-Geräte und das
Löschen von Root-qdiscs aus dem produktiven SQM-Lifecycle entfernt. Das gleicht
diese Operationen an den im Original verwendeten `ip(8)`-/`tc(8)`-Aufrufen ab.

Die Änderung ist eine Code-Paritätskorrektur, keine bestätigte Live-Reparatur:
Auf dem Zielrouter konnte ich weder die tatsächlich geladenen qdiscs noch die
DNS-/HTTPS-Erreichbarkeit nach dem Start beobachten.
