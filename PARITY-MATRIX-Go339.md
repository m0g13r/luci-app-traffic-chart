# Go339 – LISP, Zabbix, Munin, collectd, FIX und DRDA

| Funktion | Go339-Stand | Grenze |
|---|---|---|
| LISP | Paketdetektor portiert | UDP 4341/4342 quellentreu nur bei gleichen Endpunktports; TCP 4342 mit aktuellem Payload-Endmarker, keine Reassembly |
| Zabbix | Paketdetektor portiert | `ZBXD`-TCP-Signatur; BPF begrenzt auf 10050/10051 |
| Munin | Paketdetektor portiert | TCP-Prefix, Newline-/Hostname-Risiko; Hostname wird noch nicht exportiert |
| collectd | Paketdetektor portiert | UDP-Blocktypen, bis zu fünf Blöcke, Drei-Block-Minimum und AES256-Username-Längengrenze; Hostname/Username werden noch nicht exportiert |
| FIX | Paketdetektor portiert | die beiden nDPI-4.14-Startsignaturen; BPF-Kandidat TCP/9878 |
| DRDA | Paketdetektor portiert | TCP-Header-/Längenregeln; Standard-Capturekandidat TCP/446, keine verschlüsselten Varianten |
| Netify-/nDPI-Mapping | Portiert | LISP 236/236, Zabbix 288/248, Munin 311/329, collectd 171/298, FIX 230/230, DRDA 227/227 (Netify/nDPI) |
| Reverse-Mapping / Policy | Portiert | sechs Netify-IDs, Master-IDs und Text-/numerische Selektoren |
| Capturefilter | Erweitert | TCP 4342/446/4949/9878/10050/10051; UDP 4341/4342/25826; IPv4 und IPv6 |
| Metadaten | Teilportiert | Munin-/collectd-Metadatenextraktion und -Weitergabe an dpi.map/Flow-JSON offen |
| Reassembly / Session-Metadaten | Offen | keine allgemeine neue TCP-Reassembly; Z3950-/FastCGI-State- und Callback-Portierung offen |
| Verifikation | Fokussiert | gezielte und breite DPI-/Netify-/BPF-Tests, Paket-Testkompilierung, Build, Vet und `libinjection`-Tests bestanden; unselektierte `internal/traffic`-Tests überschritten Tool-Zeitlimit, Race nicht ausgeführt |
| OpenWrt | Unverändert | Paketversion `317`; SDK-/IPK- und Routertest nicht durchgeführt |

Die Netify-IDs sind gegen die veröffentlichte Agent-4.5.13-Protokolltabelle
abgeglichen. Vollständige nDPI-4.14-/Netify-Agent-v5.2-Parität bleibt offen.
Details: `CHANGES-Go339.md`.
