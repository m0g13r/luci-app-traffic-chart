# Änderungen Go419 – nDPI-TLS-NON-PQC-FLOW-Parität

Go419 ergänzt die aktuelle nDPI-Entwicklungszweig-Regel `NDPI_NON_PQC_FLOW` für TLS 1.3. Das Risiko wird erst gesetzt, wenn für denselben Flow ein gültiges ClientHello beobachtet wurde und ein sichtbares, endgültiges ServerHello eine klassische (nicht in RFC 10024 standardisierte) Key-Share-Gruppe aushandelt.

Der ServerHello-Parser wertet Extension 51 (`key_share`) aus. Er unterscheidet den speziellen Random-Wert eines HelloRetryRequest vom endgültigen ServerHello; ein HRR allein beendet die Extra-Packet-Inspektion nicht. Unvollständige bzw. strukturell ungültige Key-Shares, Server-only-Mitschnitte, TLS 1.2 und PSK-only-Handshakes ohne sichtbare Key-Share bleiben unklassifiziert.

Als post-quantum-hybrid gelten die drei standardisierten RFC-10024-Gruppen:

- `0x11EB` – SecP256r1MLKEM768
- `0x11EC` – X25519MLKEM768
- `0x11ED` – SecP384r1MLKEM1024

Klassische Gruppen wie X25519 (`0x001D`) setzen `NDPI_NON_PQC_FLOW`. Das Risiko wird in beiden Richtungen der bestehenden TLS-Flow-Map veröffentlicht. Für `NON_PQC_FLOW` wird keine Netify-Risk-ID erfunden; der Netify-ID-Mappingpfad bleibt unverändert.

Die Regel ist eine Erweiterung gegenüber dem veröffentlichten nDPI-6.0-Tag: `NDPI_NON_PQC_FLOW` befindet sich im aktuellen nDPI-Entwicklungszweig, nicht im gepinnten 6.0-Release-Enum. Die übrigen nDPI-6.0-Risikopositionen werden durch diesen Schritt nicht verschoben.
