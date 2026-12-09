# Go347 – Conntrack-FWMark in Netify-Expressions

Der Linux-ctnetlink-Decoder übernimmt `CTA_MARK` in das Flow-Modell. Der
Netify-v5.2-Soft-Dissector stellt den Wert als `fwmark` bereit und unterstützt
Präsenz-/Negationsprüfungen sowie numerische Vergleiche. Ungültig große
ctnetlink-Mark-Attribute werden abgelehnt, statt stillschweigend als null
interpretiert zu werden.

Der Wert stammt aus Conntrack-Metadaten; Flow-Erfassung ohne `CTA_MARK` liefert
wie der Netify-Agent den Standardwert null. Weitere v5.2-Flow-Felder bleiben
offen.
