# Go427 – Netify-App-Sentinel `0` aus sichtbaren Labels entfernen

## Befund

Zwei unabhängig voneinander mögliche Datenwege konnten das reservierte Netify-Unknown-Label `0` als Anwendung ausgeben:

1. `appstream.go` übernahm `detected_application_name` unverändert. Der String `0` wurde als reguläre App behandelt; dadurch wurde `detected_protocol_name` nicht als Fallback gewählt und `apps.map` erhielt den App-Namen `0`.
2. `netify_app_signatures.go` akzeptierte Signaturzeilen mit Anwendungs-ID `0`, obwohl `netifyUnknownApplicationID` genau diesen Wert als Unknown-Sentinel definiert. Ein Datensatz wie `app:0:0` konnte den Sentinel in den Tag-Index aufnehmen; `dom`-/`net`-Einträge mit ID 0 konnten ihn ebenfalls referenzieren.

## Änderung

- Der AppStream-Parser verwirft `0` und `netify.0` als Anwendungsnamen und nutzt stattdessen den erkannten Protokollnamen. Ist auch dieser leer oder `0`, wird `Unknown` verwendet.
- `cleanAppLabel` normalisiert den Null-Sentinel zu `Unknown`; Warnungsmarker und `netify.`-Präfix werden beim Erkennen des Sentinel berücksichtigt.
- Der Signaturparser ignoriert `app`-/`dom`-/`net`-Datensätze mit ID 0 und App-Datensätze mit dem Label `0`.
- Vorhandene `apps.map`-Zeilen mit dem Wert `0` werden beim Laden als unbekannt markiert; `0` wird nicht in die Pair-/Host-App-Indizes als echte Anwendung aufgenommen.
- Die Labelauflösung, App-Accounting- und Netify-Flow-Ausgabe behandeln `0` als nichtklassifizierte Anwendung, nicht als gültigen App-Namen.

## Regressionen

- `detected_application_name: "0"` + Protokoll `TLS` wird als `TLS` (`kind=p`) gespeichert.
- `netify.0` mit Protokoll-Fallback wird ebenfalls erkannt.
- `0` ohne gültigen Protokollnamen wird `Unknown`.
- Signaturdatensätze mit ID 0 und App-Tag `0` werden abgewiesen.
- Bereits vorhandene App-Map-Zeilen mit App `0` werden beim Laden neutralisiert.
