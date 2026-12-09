# Go453 – NSS-QoS-Kernelpfad auf OpenWrt-Werkzeuge umgestellt

Paketversion: `1.2.1-r9`.

## Änderung

- Die Go-Version erzeugt die nftables-Regeln weiterhin in Go, installiert sie
  aber als atomaren Batch über `nft -f -`. Damit übernimmt derselbe nft-
  Userspace-Compiler wie im enthaltenen Originalskript die Kernel-spezifische
  Expression-Kodierung. Die eigene NETLINK_NETFILTER-Expression-Implementierung
  wird nicht mehr vom produktiven SQM-Start verwendet.
- Prüfung und Löschung von `inet qos_custom` laufen ebenfalls über `nft(8)`.
- Die Go-Lifecycle-Implementierung installiert NSS-`nsstbl` und `nssfq_codel`
  jetzt mit `tc qdisc add`, so wie es das Originalskript tut. Go berechnet
  Burst, Queue-Limit und FQ-CoDel-Optionen und steuert weiterhin Start/Stop.
- Das `nsstbl`-Argument `accel_mode` wird nicht mehr künstlich auf PPE gesetzt;
  der Aufruf verwendet den vom Originalskript nicht überschriebenen `tc`-Default.
- Das SQM-Plugin bleibt der dünne Go-Adapter. Es wurde nicht durch das
  Original-Shellskript ersetzt.
- `nftables` ist jetzt als direkte Laufzeitabhängigkeit deklariert; `tc` kommt
  weiterhin über `sqm-scripts`.

## Grenzen der Verifikation

Diese Quelländerung kann ohne Zugriff auf den Zielrouter nicht als Live-Fix
bestätigt werden. Insbesondere wurden hier weder reale Router-qdiscs noch
DNS-Auflösungen oder der Aufruf betroffener Webseiten beobachtet. Erst die
Installation auf dem Router und die Kontrolle von `tc -s qdisc show` sowie
`nft list table inet qos_custom` und einer erneuten DNS-/HTTPS-Auflösung
bestätigen die tatsächliche Wirkung.
