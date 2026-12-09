# Paritätsmatrix Go329 – sechs nDPI-4.14-Dissectoren

| Funktion | Go329-Stand | Grenze / Nachweis |
|---|---|---|
| Gearman | Portiert | TCP-Nullbyte und `REQ`-/`RES`-Marker |
| Raft | Portiert | TCP-LE-Typ und -Länge; nDPI-Paketfenster bei abweichender Länge |
| Radmin | Teilweise | Gerichteter Client-/Server-Handshake und alternativer 14-Byte-Pfad; Midstream-Richtung wird angenommen |
| Ceph | Portiert | TCP-Präfix `ceph v` |
| Roughtime | Portiert | TCP/UDP, Taganzahl, Offsets und bekannte Tags |
| KCP | Portiert | UDP-Command 81–84 und passende Payload-Länge |
| Netify-/nDPI-ID-Trennung | Portiert | Sechs IDs separat; Reverse-Mapping und Policy-Selektoren getestet |
| Radmin-Risiko | Portiert | Desktop-/File-Sharing-Risikobit beim erfolgreichen Handshake |
| Linux-BPF | Teilweise | Standardports TCP/2002, 3300, 4730, 4899, 6789 und UDP/2002; keine beliebigen Ports |
| TCP-Stream-Reassembly | Offen | Keine neue allgemeine Reassembly für diesen Block |
| Vollständige nDPI-/Netify-Parität | Offen | Weitere Dissectoren, Metadaten, Risiken, Give-up und Plugins fehlen |
| Verifikation | Fokussiert | Gezielte Erkennungs-, Mapping-, Policy-, Risiko- und BPF-Tests |
| OpenWrt | Unverändert | Paketversion `317`; SDK-/IPK- und Routertest nicht durchgeführt |

Vollständige nDPI-4.14- oder Netify-Agent-v5.2-Parität ist nicht erreicht.
