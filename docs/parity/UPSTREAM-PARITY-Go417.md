# Upstream-Paritätsstatus Go417

Go417 portiert in diesem Schritt keine neue nDPI-6.0-Anwendungssignatur. Es behebt die verbliebenen Test-/Capture-Probleme und verifiziert den bestehenden Go416-Erkennungsstand gegen den vollständigen Go-Testbestand.

## Abgleich

- nDPI 6.0 hat zusätzliche Risk-Bits bis `NDPI_MAX_RISK`; Bit 51 ist kein ungültiger Wert mehr. Der Go-Parser und der Negativtest verwenden nun die richtige aktuelle Grenze.
- Die Slow-DoS-Rules, Discord Call und Free Fire bleiben aus Go416 erhalten; die Volltestsuite validiert den Gesamtrepository-Stand.
- Netify-Protokoll-IDs, Anwendungs-IDs und nDPI-Detektor-IDs bleiben getrennt. Unverifizierte Werte werden nicht ergänzt.
- Der lokale E2E-Fixture-Server ist ein Testtransport und ändert weder den V2Fly-Produktionsendpunkt noch die protokollierte logische Datenquelle.

## Nicht als Parität beansprucht

- komplette nDPI-6.0-Dissector-Menge und vollständige TLS-/TCP-Fingerprint-Engine
- vollständige Netify Agent v5 Community-/Premium-Signaturabdeckung
- echte Netify-v5-Signaturdatei zur Laufzeitvalidierung
- OpenWrt SDK/IPK und Router-Live-Capture

## Release-Verifikation

Vollständige Go-Suite, Build, Vet, Compile-only-Tests, statischer ARMv7-EABI5-Build und beide OpenWrt-Rezeptverifier sind Go417-PASS. Siehe `ABNAHME-Go417.md`.
