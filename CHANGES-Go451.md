# Go451 – aktive WAN-Erkennung statt First-Match

Paketversion: `1.2.1-r6`.

## Fehler

Der NSS-SQM-Wartepfad ordnete das SQM-Gerät dem ersten logischen netifd-Interface zu, dessen `device` oder `l3_device` passte. Wenn mehrere Interfaces dieselbe VLAN-/L2-Schnittstelle verwenden, konnte dadurch ein inaktiver oder sekundärer Uplink (zum Beispiel ein USB-Modem) statt des aktuell gerouteten PPPoE-/DHCP-/WLAN-Uplinks geprüft werden.

## Korrektur

- Kein fest codierter Fallback auf das logische Interface `wan`.
- Alle logischen Interfaces werden zunächst anhand des konfigurierten SQM-Geräts (`device` und `l3_device`) als Kandidaten ermittelt.
- Aktive IPv4- und IPv6-Default-Routen aus der Kernel-Hauptroutingtabelle werden gerätebezogen ausgewertet.
- netifd-`route`-Einträge werden zusätzlich ausgewertet und dienen auch in Policy-Routing-Konfigurationen als Quelle für die logische Interface-Zuordnung.
- PPP-/Tunnelgeräte werden über `l3_device`, physische Geräte über `device` zugeordnet.
- Route-Metriken wählen bei mehreren Kandidaten die bevorzugte Route; bei ECMP oder unabhängigen IPv4-/IPv6-Uplinks bleiben gleichrangige aktive Kandidaten erhalten.
- Wenn mehrere logische Interfaces dasselbe Gerät verwenden, aber keine aktive Route die Auswahl eindeutig macht, wird nicht willkürlich der erste Eintrag gewählt. Die Erkennung wartet erneut auf den aktuellen Routingzustand und protokolliert die Mehrdeutigkeit.
- Die Auswahl wird während des begrenzten SQM-Wartefensters erneut ermittelt, damit ein sich ändernder Failover-/Uplink-Zustand berücksichtigt wird.

## Regressionstests

Abgedeckt sind PPPoE gegenüber USB-Fallback am selben VLAN-Gerät, Umschalten auf den USB-Fallback wenn dieser die Default-Route übernimmt, DHCP-Ethernet, Wi-Fi-Station, USB-Mobilfunk, IPv6, getrennte IPv4-/IPv6-Uplinks, Netifd-Routen für Policy Routing, Route-Metriken, ECMP und mehrdeutige Kandidaten ohne Default-Route.

Go450s 4-Byte-libubox-blobmsg-Ausrichtung und Go449s History-Top-K-Grenzen 10/12/16/24 bleiben enthalten.
