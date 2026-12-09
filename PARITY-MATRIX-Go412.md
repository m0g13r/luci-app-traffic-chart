# Paritätsmatrix Go412 – CPU-Hotpath

| Bereich | Go412 | Parität / Grenze |
|---|---|---|
| TCP-BPF-Hotports | Erste acht Kandidaten werden gegen Source und Destination verschränkt geprüft | Akzeptierte Portmenge bleibt identisch; Regressionen prüfen beide Richtungen für IPv4/IPv6 |
| Große TCP-Kandidatenliste | Rest der Kandidaten bleibt kompakt-linear | Kein großer Baum, weil der maximale dynamische UDP-Filter sonst die 4.096-Instruktionsgrenze sprengte |
| UDP/TFTP | Bestehende UDP-Prüfung und dynamische TFTP-Portliste unverändert | Maximal 256 dynamische Ports bleiben unter 4.096 Instruktionen; beide TFTP-Richtungen getestet |
| Grundfiltergröße | 1.991 Classic-BPF-Instruktionen | Kernel-Limit im lokalen Builder-Test geprüft; kein Filter-Attach auf dem Router |
| Typische HTTPS-Pakete | IPv4 28, IPv6 24 ausgeführte BPF-Instruktionen | Gemessen im lokalen Interpreter; nicht gleichbedeutend mit Prozent CPU auf dem Router |
| Ancillary-Daten | In-place-Auswertung von `SO_TIMESTAMPNS` und `PACKET_AUXDATA` | 0 B/op und 0 Allokationen im Fixture; CMSG-Längen/Alignment geprüft, kein Live-Kernel-Capture |
| VLAN/MAC | Native VLAN-Tuple-Keys und gecachte IP-/VLAN-MAC-Schlüssel | Legacy-Textformat wird beim Snapshot/Flush erzeugt; Map-Grenzen und Expiry bleiben getestet |
| QUIC/SNI/TLS | Tuple-Indizes und Empty-Payload-Fastpath | Protokollsignaturen und Flow-State bleiben durch bestehende Regressionen abgesichert |
| DPI-Dispatch | Atomarer unveränderlicher Engine-Snapshot statt Registry-Mutex pro Paket | Engine-State bleibt sequenziell durch Capture-Owner verarbeitet |
| Build/Test | Vollsuite Exit 0; `go build`, `go vet`, ARMv7-Build und beide OpenWrt-Verifier bestanden | 5.320 Pass-Ereignisse, 6 umgebungsabhängige Live-Tests übersprungen; Mock-Paketbuild lief ins 180-s-Limit |
| Hardware | Noch nicht verifiziert | CPU-Prozent, Temperatur, Paketverlust, NSS/QoS und reale AF_PACKET-Kosten am R7800 bleiben offen |

Details: `CHANGES-Go412.md` und `PORTIERUNGS-AUDIT-Go412.md`.
