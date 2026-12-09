# Go349 – TLS-JA4-Expressions

Der Netify-v5.2-Soft-Dissector kann `tls_ja4` auf Vorhandensein, exakten Wert
oder Regex prüfen. Der Ausdruck erhält den im bestehenden TLS-Fingerprint-
Cache erfassten Client-JA4-Wert; es werden keine TLS-Versionen oder
Cipher-Suites aus ClientHello-Angeboten als Server-Aushandlung ausgegeben.

TLS-Version, Cipher-Suite und ECH-Version bleiben ohne die jeweils
referenzgetreuen Flow-Metadaten weiterhin offen.
