Aktueller Quellstand: **Go438**. Go438 speichert kanonische Conntrack-Netlink-Payloads in gemeinsam genutzten, unveränderlichen 4-KiB-Blöcken; Cache-Generationen übernehmen Referenzen statt Bytekopien. Der 1.000-Payload-Speicherbenchmark reduziert Allokationen um 89,4 % und `B/op` um 2,3 %. Die Vollsuite ist mit 4.554 PASS, 6 SKIP und 0 FAIL grün. Details: `../../CHANGES-Go438.md` und `../../ABNAHME-Go438.md`. Go436 verwendet im Capture-MAC-Tracker einen typisierten IP-/VLAN-Key, entfernt den separaten String-Key-Cache und speichert MACs bis zum Export nur als sechs Bytes; Map-Format und VLAN-Fallback bleiben identisch. Conntrack-/DPI-Zustände und Erkennungsregeln bleiben unverändert. Das Go-Modul hat keine direkten externen
Go-Modulabhängigkeiten; `go.mod` ist stdlib-only und `go.sum` leer. Die OpenWrt-
Buildvorbereitung lädt keine Drittanbieterquelle und wendet keine Module-Patches
an. Die nachfolgenden historischen Portierungsnotizen können frühere
LibInjection-/HTTP-Risk-Funktionen erwähnen; sie sind im Go429-Produktionscode
entfernt. Go431 entfernt zusätzlich ungenutzte Kerberos-/FastCGI-/Munin-/Collectd-Zusatzmetadaten, erhält jedoch die vier App-Erkenner. Go432 entfernt redundante Signaturstatistiken aus dem Laufzeitkatalog und das doppelte generische Network-Category-Cachefeld; Go433 entfernt die daraus abgeleiteten Protokoll-Selector-Maps und ungenutzte Kategorie-Tag-Strings; Go434 bündelt wiederholte DPI-Tuple-Lookups und vermeidet temporäre Tuple-/Key-Slices; Go435 begrenzt die BusyBox-Testprozesse, beseitigt einen `t.Setenv`/`t.Parallel`-Panic und beschleunigt den 24-Poll-Timeouttest ohne die Produktionsfrist zu ändern. Dynamische Soft-Dissector-Regeln bleiben aktiv. Laufzeit-/Paketabhängigkeiten siehe `DEPENDENCIES.md` und
`../openwrt/DEPENDENCIES.md`.

### Go287 – native nDPI-inspirierte Protokoll-Dissektoren

Go287 ergänzt DNS/SNI, TLS-/QUIC-Fingerprints und Domainregeln um unabhängige
Go-Parser für WireGuard, OpenVPN, STUN/TURN, SSH, DHCPv4/v6, NTP, CoAP, MQTT,
RDP, mDNS, LLMNR, SSDP/UPnP, SIP, SNMP, TFTP, HTTP, FTP, SMTP, POP3, IMAP,
SMB, LDAP/CLDAP, RADIUS, MySQL, PostgreSQL und Redis. Die Auswahl folgt dem
nDPI-Architekturmuster: Transport-/Port-Kandidaten, danach Wire-Validierung und
begrenzter Flow-Zustand. Es wird kein libndpi-Code übernommen oder gelinkt;
die Parser basieren auf öffentlichen Protokollspezifikationen.

Die Komponente läuft nur bei `apps=1` und veröffentlicht kurzlebige
Flow-Zuordnungen atomar in `OUT_DIR/dpi.map` oder im konfigurierten
`native_dpi_map`-Pfad. Der Aggregator liest exakt denselben Pfad. Konkrete
Netify-, DNS-, SNI- und Domain-App-Ergebnisse haben Vorrang. Conntrack-
Byte-/Paketzähler bleiben unverändert.

TFTP unterstützt RRQ/WRQ und dynamische Transfer-IDs. Nach einem gültigen
Request wird der Client-TID kurzzeitig in den AF_PACKET-BPF aufgenommen; nach
der ersten passenden Serverantwort kommt der Server-TID hinzu. Beide Ports
werden nach Ablauf der begrenzten Sitzung entfernt. Die dynamische Liste ist
auf 256 Transferports begrenzt; der klassische BPF-Builder nutzt 32-Bit-JA-
Trampoline, damit die IPv4-/IPv6-Zweige auch bei maximaler Portliste gültig
bleiben. Go validiert stets Client-IP/-Port, Server-IP, Server-TID und den
richtungsspezifischen TFTP-Opcode – es wird kein pauschaler UDP-Capture geöffnet.
SIP, SNMP, HTTP, FTP, SMTP, POP3, IMAP und SMB validieren ihre Startzeilen,
Header beziehungsweise Protokollrahmen und Längen vor der Klassifizierung.
HTTP, Dateiübertragung, Mail und LDAP verwenden begrenzte TCP-Reassembly;
SMB klassifiziert auf TCP/445 vollständige RFC-1002-NetBIOS-Session-Message-Frames und trennt SMBV1/SMBV23. LDAP/CLDAP
validiert LDAPMessage-BER, Message-ID, Operation und optionale Controls; RADIUS
prüft Code, deklarierte Paketlänge mit RFC-Paddingbehandlung und die vollständige
UDP-Attribut-TLV-Kette. MySQL prüft das Protocol-10-Greeting und das
HandshakeResponse41-Framing; PostgreSQL prüft Startup-, SSL-/GSSENC-, Query-
und ausgewählte Backend-Frames. Redis validiert bekannte RESP-Clientkommandos
sowie begrenzte RESP2-/RESP3-Serverantworten einschließlich Maps, Sets, Pushes
und Attribute. RESP3-Streaming-Strings und gestreamte Arrays/Maps/Sets sowie
vollständige Framing-Prüfung gepipelineten Client-/Serververkehrs sind begrenzt
unterstützt. Vollständige Befehls-/Schlüsselsemantik bleibt unimplementiert. Datenbankports 3306/5432/6379 sind nur Kandidaten,
die Payloadprüfung bleibt zwingend.

Im `dpi.map` landen keine Payloads oder Nutzdaten, sondern nur Flow-Tupel,
Protokollnamen und Ablaufzeitpunkte. Parser, TCP-Streams und Protokollzustände
haben feste Größenlimits und TTLs. Unvollständiger oder mehrdeutiger Verkehr
bleibt unbekannt.

Go287 ergänzt einen internen DPI-Engine-Lifecycle: eine prioritätsgeordnete Registry dispatcht jedes Paket an zwei unabhängige Go-Engines (Protokollklassifikation und TLS/SNI-Metadaten), vereinigt dynamische UDP-Ports und führt die Flushes aller Engines aus. Traffic Chart startet oder kontaktiert dafür keinen Netifyd-Prozess. Die originale nDPI-Engine und die vollständige nDPI-Parität bleiben offen. Netify
führt Anwendungs- und Master-Protokoll-ID getrennt; die IDs werden zusammen mit
dem Label in `dpi.map` gehalten und bis in die Live-Flow-Zeile
(`dpi_protocol`, `dpi_protocol_id`, `dpi_master_protocol`,
`dpi_master_protocol_id`) weitergereicht. TLS-Service-Ports werden erst nach
einer vollständigen ClientHello zu HTTPS, SMTPS, IMAPS, DoT usw. remappt.
`native_dpi_protocols`/`NATIVE_DPI_PROTOCOLS` unterstützt `ALL=include/exclude`,
Detektorregeln nach Netify-Protokoll-ID und nDPI-Bitmasken-Semantik. Der Aggregate-Fastpath lässt kurzlebige
native DPI-Labels nicht ungeprüft stehen.

Diese Schicht ist eine eigenständige Go-Neuimplementierung, keine Bindung an
libndpi. Ausgewählte TLS-, HTTP- und DNS-Risikoregeln samt nDPI-/Netify-ID-Mapping sind
portiert. Go287 ergänzt HTTP-Statusfehler 400–509, veraltete Apache-/nginx-
Serverversionen sowie DNS-RCODE-Fehler, die nDPI-4.6-Liste obsoleter Antwort-
RR-Typen, UDP-Großpakete oberhalb des gespeicherten EDNS0-Limits und
`MINOR_ISSUES` bei TTL=0 in DNS-Answer-Records (nicht Query/Authority/Additional).
DNS UDP/TCP
auf Port 53 wird erst nach Wire-Validierung erkannt; TCP nutzt das DNS-
Längenframing. Antwort-Risiken werden in beide Flow-Richtungen weitergereicht. Go287 erhält
außerdem das IP-Fragmentmerkmal über IPv4-/IPv6-Reassembly und portiert
`DNS_FRAGMENTED` für UDP und TCP sowie IPv6 Atomic Fragments, wenn der feste
IPv6-Header direkt `Next Header = 44` enthält. Die DGA-/
Reputationsregeln und weitere DNS-Risiken sowie die vollständige Risk-Engine,
Detection-API, Kategorien, Protokolltabellen, interner DPI-Plugin-Lifecycle und
originale nDPI-/native-Skeleton-Engines samt Flow-State-/Event-Modell bleiben
offen.

Go287 ergänzt außerdem die selektierten SSH-Version- und Cipher-Risiken aus
nDPI 4.6. Validierte SSH-Identifikationszeilen werden auf TCP/22 und TCP/830
auf fünf bekannte Softwarefamilien geprüft; KEXINIT-Nachrichten werden nach
Paketlänge, Padding und Stringgrenzen geparst. Client→Server- und
Server→Client-Cipher werden getrennt ausgewertet. Das Extra-Packet-Fenster ist
auf zwölf weitere Pakete, das konfigurierte Detection-Budget und das bestehende
TTL begrenzt. HASSH, Host-Key-Fingerprints und vollständige SSH-KEX-Analyse
bleiben offen.
Go287 portiert die nDPI-4.6-SMB-Klassifikation als getrennte Protokollpaare:
SMBV1 (16) und SMBV23 (41) mit NETBIOS als Master (10). SMB1-NEGOTIATE wird
nicht klassifiziert; ein späteres SMB1-Kommando wird nach TCP-Reassembly als
SMBV1 erkannt und setzt `SMB_INSECURE_VERSION`. SMB2/3 wird als SMBV23 erkannt.
Netify-Risk-ID und Bitmap werden bidirektional persistiert. Die `SMB`-Policy
schaltet beide Detektoren gemeinsam; die beiden Protokoll-IDs können auch einzeln
selektiert werden. Dialect-/Signing-/NTLMSSP-/Share-Metadaten fehlen weiterhin.

Die Registry-Grundstruktur selbst ist vorhanden, aber nur teilweise portiert. Die Detailgrenzen
stehen in `../CHANGES-Go287.md` und `../PARITY-MATRIX-Go287.md`.

**Lizenz-/Implementierungshinweis:** `NDPI-DESIGN-REFERENCE-NOTICE.md`
dokumentiert die unabhängig rekonstruierte Go-Ersatzimplementierung und ihre
Referenzgrundlagen. Originale nDPI-C-Dissektoren, Signaturtabellen und
dual-lizenzierte DNS/TLS/QUIC-Dissektoren werden nicht eingebunden.
`trafficchartd` bleibt CGO-frei und benötigt keine libndpi- oder libpcap-Bibliothek.
Go429 hat keine direkten Drittanbieter-Go-Abhängigkeiten; Details stehen in `DEPENDENCIES.md` und `../THIRD_PARTY_NOTICES.md`.

### Go265 – QUIC Retry und Initial-CID-Änderungen

Go265 validiert QUIC-Retry-Integrität für v1 und v2, bindet Retry an den
authentifizierten Client-Initial-Flow, prüft das Retry-Token bei Folge-Initials
und verfolgt den Wechsel der Initial-Schlüssel-DCID auf die Retry-SCID. Nach
dem ersten Server Initial wird außerdem die Paket-DCID-Änderung auf die
Server-SCID verfolgt, ohne die bereits abgeleiteten Initial-Schlüssel zu
verändern. Packet Numbers werden gemäß RFC 9000 über Retry hinweg nicht
zurückgesetzt.

Diese Unterstützung betrifft ausschließlich Initial-Handshake-Pakete.
Vollständige 1-RTT-Connection-ID-Rotation und Netzwerkpfad-Migration sind noch
nicht implementiert.

# OpenWrt-Integration und Installation

Das einzelne Go-Binary `trafficchartd` enthält Aggregator, Capture, DNS/SNI,
Netzwerk- und Hostabfragen, Persistenz, rpcd-Methoden sowie die operative
NSS/SQM-Shaper-Logik. Die beiden verbleibenden Shell-Dateien sind keine
parallelen Backends: `openwrt/trafficchart` stellt den von OpenWrt benötigten
`rc.common`-/procd-Einstieg bereit und `openwrt/nss-trafficchart.qos` erfüllt
die `sqm-scripts`-Hooks `sqm_start()`/`sqm_stop()` und delegiert den Ablauf an
`trafficchartd`.

## Build und Staging

Im Verzeichnis `go/`:

```sh
# Lokales Build (Architektur des Build-Hosts)
make build

# Beispiel: statisches OpenWrt-Build für ARM64 und Staging-Root
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 make install DESTDIR=/tmp/trafficchart-root

# Alternativen für andere Router-Architekturen
GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0 make install DESTDIR=/tmp/trafficchart-root
GOOS=linux GOARCH=mipsle GOMIPS=softfloat CGO_ENABLED=0 make install DESTDIR=/tmp/trafficchart-root
```

`make build` und `make install` verwenden standardmäßig `CGO_ENABLED=0`; bei
OpenWrt-Cross-Builds sollte `GOOS=linux` gesetzt sein. `DESTDIR` ist ein Paket-/
Staging-Verzeichnis und wird vor alle Zielpfade gesetzt. Ohne `DESTDIR` installiert
`make install` direkt in die konfigurierten OpenWrt-Systempfade; dafür sind
entsprechende Schreibrechte erforderlich. Die Pfade sind über Make-Variablen
anpassbar (`PREFIX`, `SYSCONFDIR`, `LIBDIR`,
`LIBEXECDIR`, `RPCD_ACL_DIR`, `LUCI_MENU_DIR`, `LUCI_RESOURCEDIR` und
`SQM_LIBDIR`).

Das Installationsziel enthält:

- `/usr/bin/trafficchartd`, `/usr/libexec/trafficchart-domains-update` als Symlink auf das Go-Binary und `/etc/init.d/trafficchart`
- `/usr/libexec/rpcd/luci.trafficchart` als Symlink auf das Go-Binary
- `/usr/lib/sqm/nss-trafficchart.qos` samt Hilfedatei als SQM-ABI-Adapter
- die vorhandene LuCI-JavaScript-Oberfläche sowie Menü- und RPCD-ACL-Dateien
- `/etc/config/trafficchart` als Startkonfiguration (eine vorhandene Datei wird
  nicht überschrieben) und `/etc/sysctl.d/99-trafficchart.conf`

Die Architektur muss zum Router passen. Die Makefile-Ziele `cross` und
`cross-mipsle` erzeugen zusätzliche Linux-Builds für amd64, ARM64, ARMv7 und
MIPS Little Endian (soft-float). `make verify-layout` prüft, dass keine alten
Shell-Backendskripte in `openwrt/` liegen.

## Runtime-Aufteilung

Der `rc.common`-Adapter fragt `trafficchartd service-startup` nach dem
validierten 6-Feld-Startplan (Dienst, native App-Namen, DNS-Namen, Reverse-DNS,
Domain-Updater und Update-Intervall) und registriert die Prozesse bei procd.
Traffic Chart ermittelt App-Namen selbst: native Go-DPI, DNS/SNI-Beobachtung
und die lokal installierte V2Fly-Domain-Datenbank arbeiten innerhalb des
Traffic-Chart-Dienstes. Der Startpfad sucht keinen `netifyd`, liest keine
Netifyd-Sockets, verändert keine fremden Capture-Filter und startet keinen
fremden Dienst. Netify-kompatible Protokoll-IDs und Flow-JSON bleiben lediglich
Export-/Importformate. Deshalb läuft der gemeinsame SNI-Capture auch dann,
wenn `dns_names=0`, solange `apps=1` gesetzt ist. Der Aggregator behandelt
`SIGTERM` selbst und schließt offene History-Buckets sowie Persistenzziele.
Capture läuft mit AF_PACKET im Go-Prozess; es gibt keine `tcpdump`-, Demux-
oder FIFO-Unterprozesse.

### Optionale JA3-/JA4-/JA3S-/JA4S-App-Signaturen

Go265 erfasst sichtbare TLS-ClientHello-Fingerprints fuer TCP und QUIC Initial
(JA3/JA4) sowie JA3S und JA4S aus zugeordneten TLS-ServerHello-Antworten ueber
TCP und QUIC Server Initial (QUIC v1/v2). Die atomare `OUT_DIR/tlsfp.map` enthaelt
12 Spalten: die bisherigen 10 ClientHello-Felder, danach JA3S (Spalte 11) und
JA4S (Spalte 12). Der Reader bleibt kompatibel mit alten 10-/11-Spalten-Dateien
und dem 12-Spalten-Go263-Format.

Die optionale Datei liegt standardmaessig unter
`/etc/trafficchart/tls-fingerprints` und verwendet tab-getrennte Zeilen:

```text
ja4	<exakter-ja4-fingerprint>	<App-Name>
ja3	<exakter-ja3-hash>	<App-Name>
ja4s	<exakter-ja4s-fingerprint>	<App-Name>
ja3s	<exakter-ja3s-hash>	<App-Name>
ja4s-pair	<JA4>:<JA4S>	<App-Name>
ja3s-pair	<JA3>:<JA3S>	<App-Name>
```

Die case-sensitiven ALPN-Endzeichen in JA4/JA4S bleiben beim Laden der Regeln
erhalten; nur Protokollpraefix und Hex-Hashes werden normalisiert. Die Prioritaet
innerhalb der TLS-Fingerprintregeln lautet: JA4+JA4S-Paar,
JA3+JA3S-Paar, JA4, JA3, JA4S und JA3S. Bekannte Service-Domain-/Hostregeln
und konkrete Netify-DPI-Labels bleiben davor. Es werden keine generischen
App-Zuordnungen mitgeliefert, da Client-/Serverstack-Fingerprints allein nicht
beweisen, welche Benutzeranwendung den Datenverkehr erzeugt.

JA3S und JA4S werden aus einer sichtbaren TCP-TLS-ServerHello-Antwort gewonnen,
aber nur wenn vorher derselbe ClientHello-Flow beobachtet wurde. JA4S folgt dem
FoxIO-Format `a_b_c`: Transport/Version/Extension-Anzahl/ALPN, ausgewaehlter
Cipher und SHA-256-Kurzhash der Extension-IDs in Wire-Reihenfolge. Das ServerHello-
ALPN wird als RFC-7301-Liste mit genau einem gewaehlten Protokollnamen dekodiert.
JA4S behaelt
GREASE-Extensionen; JA3S entfernt sie. QUIC Server Initial wird noch nicht fuer
JA3S/JA4S ausgewertet.

**Lizenzhinweis:** JA4S ist von FoxIO, LLC als JA4+-Software unter FoxIO License
1.1 gelistet. Diese Lizenz beschraenkt Nutzung und Weitergabe auf
nicht-kommerzielle Zwecke; internal-business use ist nach Lizenztext nur dann
eingeschlossen, wenn die Software nicht direkt monetarisiert wird. Monetisierte
oder andere kommerzielle Bereitstellung kann eine separate OEM-/FoxIO-Lizenz
erfordern. Das Paket installiert den Hinweis
`/usr/share/licenses/luci-app-traffic-chart/JA4S-LICENSE-NOTICE.txt`; pruefe
vor kommerzieller Verteilung die aktuelle [FoxIO License 1.1](https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE)
und klaere den konkreten Einsatz mit FoxIO. Die JA4S-Parserimplementierung in
Go wurde unabhaengig geschrieben; FoxIO-Quellcode wurde nicht uebernommen.

## Noch nicht vollständig verifiziert

Die Go-Test-Suite, Race-Tests, `go vet`, statische Linux-Cross-Builds und
native nftables-/Paketpfadtests in einem isolierten Linux-Netzwerk-Namespace
prüfen die implementierten Pfade. Es liegt noch keine Validierung auf echter
OpenWrt-Hardware mit Qualcomm-NSS-Offload vor. Auch die externe AWK-Seed-Parity-
Suite ist nicht Bestandteil dieses Quellarchivs. Damit sind weder eine
Hardwarefreigabe noch vollständige 1:1-Parität zu jedem OpenWrt-/Kernel-/NSS-
Treiberstand belegt.
## Optionale Kernelabhängigkeit für DNS-Redirect

Die NSS/SQM-Option `dns_redirect` ist standardmäßig deaktiviert. Wird sie
aktiviert, müssen `kmod-nft-fib` (FIB-Expression) und `kmod-nft-nat`
(REDIRECT-Expression) für genau den installierten OpenWrt-Kernel verfügbar
und geladen sein. Beide sind optionale Kernelabhängigkeiten der
DNS-Redirect-Funktion, keine Voraussetzung für den übrigen Daemon oder den
normalen NSS-Klassifizierungspfad. Kernelmodule dürfen nicht zwischen
verschiedenen Firmware-/Kernel-Builds ausgetauscht werden.

Für ein Release, das DNS-Redirect einschließt, muss zusätzlich zum normalen
Testlauf der strikte Kernel-Gate `make test-isolated-require-nft-fib` auf dem
Zielkernel bestehen. In generischen CI-Containern ohne `nft_fib` ist der
portable `make test-isolated`-Lauf weiterhin zulässig; sein Skip ist dabei
kein Nachweis für die DNS-Redirect-Funktion.


## Native OpenWrt-Paketdefinition

Zusätzlich zum lokalen Staging steht ein Buildroot-Rezept unter
`../openwrt/package/traffic-chart/` zur Verfügung. Es baut den Go-Daemon mit
dem Go-Hostcompiler aus dem OpenWrt-Packages-Feed. Das Haupt-IPK deklariert
als direkte Laufzeit-Abhängigkeiten ausschließlich `luci-base`, `sqm-scripts`
und `kmod-nft-core` (plus Go-Architekturfilter). `rpcd` wird durch `luci-base`
nachgezogen; `kmod-nf-conntrack` folgt transitiv über `kmod-nft-core` →
`kmod-nf-nat`. Das optionale DNS-Redirect-Metapaket zieht zusätzlich
`kmod-nft-fib` und `kmod-nft-nat`, ohne DNS-Redirect automatisch zu aktivieren.
Die auf die OpenWrt-Target-Feeds gepinnten Abhängigkeiten und alle transitiven Pakete
stehen in `../openwrt/DEPENDENCIES.md`. Installations- und Testanleitung:
`../openwrt/package/traffic-chart/README.md`.

Ein echtes OpenWrt-SDK/IPK-Build wurde nicht ausgeführt. Vor öffentlicher
Paketveröffentlichung muss zudem die projektweite Lizenz geklärt werden.
