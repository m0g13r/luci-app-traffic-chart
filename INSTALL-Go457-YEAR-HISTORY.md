# Go457 – Installation und Jahres-History

- Paketversion: `1.2.1-r12`.
- Backend und LuCI gemeinsam aktualisieren.
- `history_1d.json` nicht löschen oder zurücksetzen.

Go457 schreibt für neue offene und abgeschlossene Tages-Buckets alle
Identitäten, die im begrenzten Tages-Akkumulator vorhanden sind (bis zu 1.024
pro Dimension). Die sichtbare Jahresansicht zeigt weiterhin die globalen Top
24. Die 5-Minuten- und Stunden-History behalten ihre bisherigen Grenzen.

Bereits vorhandene `(other)`-Summen enthalten keine ursprünglichen Schlüssel
und können nicht rückwirkend zerlegt werden. Sie bleiben in der Year-Ansicht
sichtbar. Mit jedem neuen Tages-Bucket werden künftig mehr tatsächliche Namen
für die globale Rangfolge verfügbar. Ein Reset würde die alten Informationen
nicht wiederherstellen und ist für die Korrektur nicht erforderlich.
