# Go346 – Netify-v5.2-Risikoausdruecke

Der Netify-Soft-Dissector wertet jetzt `risks` als Vorhandensein, negierte
Prüfung sowie `==`/`!=` gegen unterstützte Risiko-Namen und Netify-Risiko-IDs
aus. `ndpi_risk_score`, `ndpi_risk_client` und `ndpi_risk_server` unterstützen
Präsenz- und numerische Vergleiche. Die Werte werden aus dem bereits
ermittelten nDPI-Risikobitmap abgeleitet und an die Flow-Expressions
weitergereicht.

Die Umsetzung verwendet nur Risiken, die der aktuelle Go-nDPI-Mapper kennt;
neue Netify-v5-Risiko-IDs ohne passende Go-Risikodaten werden nicht
vorgetäuscht. Weitere v5.2-Flow-Felder und der vollständige Flow-Event bleiben
offen.
