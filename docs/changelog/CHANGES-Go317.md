# Go317 – SSH HASSH/HASSHServer portiert

Go317 erweitert den bisher auf SSH-Erkennung, Versionsregeln und obsolete Cipher beschraenkten SSH-Pfad um Client-/Server-Fingerprinting aus `SSH_MSG_KEXINIT`.

## Runtime-Implementierung

- Liest und validiert alle zehn SSH-KEXINIT-Name-Lists sowie `first_kex_packet_follows` und das Reserved-Feld. Laengen, Packet-Frame, Padding, ASCII-Name-List-Format und die exakte Payload-Grenze werden geprueft.
- Berechnet HASSH Client aus `KEX;encryption_client_to_server;mac_client_to_server;compression_client_to_server`.
- Berechnet HASSH Server aus `KEX;encryption_server_to_client;mac_server_to_client;compression_server_to_client`.
- Bewahrt Reihenfolge und Originalschreibweise der Algorithmuslisten. Host-Key-Algorithmusliste und Language-Listen werden validiert, aber nicht in den HASSH-Hash aufgenommen.
- Fuehrt HASSH-Hashes und Algorithmuslisten in beiden nativen DPI-Tuple-Richtungen und anschliessend durch tuple-/NAT-aware Aggregator-Lookup.
- Erweitert `dpi.map` rueckwaertskompatibel: bisherige 3/5/6-Spaltenzeilen bleiben lesbar; SSH-Zeilen mit Fingerprint verwenden zehn Spalten. Die beiden Algorithmusstrings werden hex-kodiert abgelegt.
- Erweitert Flow-JSON um `ssh_hassh_client`, `ssh_hassh_server`, `ssh_hassh_client_algorithms`, `ssh_hassh_server_algorithms` und `ssh_hassh_version` (`1.0`).
- Erkennt bei beobachtetem TCP-SYN eine neue Verbindungsinkarnation anhand einer geaenderten ISN. Gleiche ISN bleibt eine SYN-Retransmission; andere ISN setzt Flow-State, beide TCP-Reassembly-Richtungen, TLS-Extra-State und alte Tuple-Map-Eintraege zurueck. Fuer SYN-Payload wird das SYN-Sequenzbyte bei der Reassembly beruecksichtigt.
- Loescht Fingerprint-Metadaten eines alten SSH-Flows beim Start einer neuen SSH-Verbindung mit demselben 5-Tupel, damit die DPI-map-TTL keine alten Identitaeten auf neue Verbindungen uebertraegt.
- Bestehende SSH-Versionserkennung, obsolete-Cipher-Risiken und das begrenzte Extra-Packet-Fenster bleiben aktiv.

## OpenWrt

- Paketversion erhoeht von `310` auf `311`, da installierter Runtime-Code und Flow-JSON erweitert wurden.
- Keine neuen Runtime-Paketabhaengigkeiten. Direkte Runtime-Abhaengigkeiten bleiben `luci-base`, `sqm-scripts` und `kmod-nft-core`.
- Geraete-/Board-unabhaengige OpenWrt-24.10+-Builddefinition bleibt unveraendert.

## Grenzen

HASSH ist ein Fingerprinting-Merkmal (MD5 als kanonisches kurzes Kennzeichen), keine kryptographische Integritaetspruefung. HASSH selbst erzeugt keine nDPI-Risk-Bits oder Netify-Risk-Scores. Die Implementierung deckt nur beobachtete, vollstaendige und unverschluesselte KEXINIT-Nachrichten im begrenzten SSH-TCP-Stream ab. Sie portiert keine vollstaendige SSH-Transport-State-Machine, keine Rekey-/Sessionzustandsmaschine und keine Host-Key-Fingerprints. Eine vollstaendige 1:1-nDPI-/Netify-Portierung ist weiterhin nicht erreicht.
