# Paritätsmatrix Go229 – Persistenzziel-Merge

| Originalverhalten | Go229-Portierung | Nachweis |
|---|---|---|
| `_clean()` dedupliziert Symlink-Aliase innerhalb einer Tier-Liste über die aufgelöste Verzeichnisidentität | `cleanPersistList()` behält diese bestehende Semantik | `TestCleanPersistListMatchesShippedShellClean` |
| `PERSIST_TARGETS` verwendet anschließend `_seen2` und vergleicht exakte Pfadwörter | Cross-Tier-Merge in `loadHistoryTargets()` nutzt den bereinigten Pfadstring als Schlüssel | `TestHistoryTargetsMergeCrossTierByConfiguredSpellingLikeShell` |
| identische Schreibweise über mehrere Tier-Listen | Tiers werden in einem Ziel zusammengeführt | `TestHistoryTargetsKeepUnavailableMountByLexicalPath` |

Nicht abgenommen: vollständige Projekttestsuite, OpenWrt-/NSS-/PPE-Hardware
und vollständige funktionale 1:1-Gesamtsystemparität.
