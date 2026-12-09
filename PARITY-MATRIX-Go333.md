# Paritätsmatrix Go333 – Kerberos-Metadaten aus nDPI 4.14

| Funktion | Go333-Stand | Grenze / Nachweis |
|---|---|---|
| Kerberos TCP/UDP-Erkennung | Aus Go332 übernommen | Port 88, TCP-Längenpräfix, Body-Grenze und ASN.1-Nachrichtentypfenster |
| AS-REQ Realm / Domain | Portiert | nDPI-Offset-/Markerpfad, druckbar/klein und begrenzt |
| AS-REQ Username | Portiert | Principal-Komponente; `host`-/`ldap`-Präfixkomponente übersprungen |
| AS-REQ Hostname | Portiert | Principal-Komponente mit abschließendem `$` |
| TGS-REQ Realm / Domain | Portiert | nDPI-Service-Principal-Realm-Offsetpfad |
| TGS-REP Metadaten | Offen | `krb_parse()` / ASN.1-Feldextraktion fehlt |
| Extra-Packet-Callback | Offen | nDPI Antwort-/Fünf-Paket-Callback fehlt |
| Metadaten-Flow-State | Portiert | erster nichtleerer Wert pro Feld; Flow-begrenzt |
| `dpi.map` | Portiert | neues validiertes 9-Spaltenformat; alte 3-/5-/6-/10-Spaltenformate bleiben gültig |
| Forward-/Reverse-Tuple | Portiert | Metadaten bidirektional; widersprüchliche NAT-Sicht wird nicht zusammengeführt |
| Flow JSON | Portiert | `kerberos_domain`, `kerberos_hostname`, `kerberos_username` optional |
| Netify-/nDPI-ID-Mapping | Aus Go332 übernommen | Kerberos Netify-ID 111, Master-ID 111, nDPI-Detector-ID 111 |
| Policy / Capturefilter | Unverändert aus Go332 | Text-/numerische Policy, TCP/UDP 88 in IPv4/IPv6 |
| Vollständige ASN.1-/Kerberos-Semantik | Offen | keine RFC-4120-Vollvalidierung, Ticket-/Preauth-Prüfung oder Kryptografie |
| Verifikation | Fokussiert | Go333-Tests und breite native DPI-/Netify-/BPF-Regression, Testkompilierung, Build und Vet bestanden; Vollsuite nicht vollständig ausgeführt |
| OpenWrt | Unverändert | Paketversion `317`; SDK-/IPK- und Routertest nicht durchgeführt |

Vollständige nDPI-4.14- oder Netify-Agent-v5.2-Parität ist nicht erreicht.
