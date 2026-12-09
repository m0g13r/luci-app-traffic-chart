# PARITY-MATRIX-Go254

| Shell-Verhalten | Go254-Portierung | Nachweis |
|---|---|---|
| `jsonfilter` fragt `up` nicht als Voraussetzung für `address` ab | `up` wird als unverarbeitetes JSON-Feld gehalten und kann das Parsing der Adresswerte nicht durch einen Typfehler verhindern | `TestNSSNetworkStatusReadinessMatchesShippedShellFirstAddressQueries` |
| `jsonfilter` liefert nicht-stringförmige `address`-Werte als Text | `json.RawMessage` wird in Stringtext überführt; fehlend/null bleibt leer | BusyBox-ash-/jq-Kompatibilitäts-Differentialtest und direkte Regressionstests |
| `[ -n ]` nach Command-Substitution | abschließende LF werden entfernt, andere Whitespace-Zeichen bleiben | bestehender Shell-Differentialtest |
| nur `[0].address` wird abgefragt | nur erstes IPv4-/IPv6-Arrayelement wird berücksichtigt | bestehender Shell-Differentialtest |
| Vollständige funktionale 1:1-Parität des Gesamtsystems | Nicht belegt | SDK-/Hardware-/Lizenz- und weitere Differential-Gates bleiben offen |
