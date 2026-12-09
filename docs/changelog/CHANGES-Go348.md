# Go348 – DNS-Hostname in Netify-Expressions

Der Netify-v5.2-Soft-Dissector kann `dns_hostname` getrennt vom allgemeinen
erkannten Hostnamen prüfen. Der Wert wird nur gesetzt, wenn die aktuelle
Hostzuordnung aus dem DNS-Cache stammt; SNI-, Reverse-DNS- und Netify-Hostwerte
werden nicht als DNS-Name ausgegeben. Namensvergleiche sind
case-insensitiv, `rx:`-Regex-Ausdrücke werden unterstützt. Die ungewöhnliche
Referenzsemantik von Regex-`!=` (immer wahr) ist beibehalten.

Weitere Hostquellen und v5.2-Flow-Felder bleiben offen.
