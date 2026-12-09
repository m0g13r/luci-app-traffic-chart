# Go237 – Domain-Updater-Redirect-Parität

| Shell-Verhalten | Go237-Portierung | Nachweis |
|---|---|---|
| Fehler beim initialen `: > fetch.detail` ist ein fataler ash-Redirect-Fehler | ash-Diagnose, keine Downloader-Ausführung, typisierter Abbruch mit Exitstatus 1 und generischem EXIT-Cleanup-State | `TestDomainFetcherDetailRedirectFailuresMatchShippedShell/initial_truncate` |
| Cleanup aktualisiert `last_attempt` auf den Abbruchzeitpunkt und loggt nicht via normalem `fail()` | Go-Abbruchpfad verwendet `time.Now()` und unterdrückt den normalen Logger | Abbruchpfad in `updateDomainDatabaseWithOptions` |
| Fehler beim finalen `echo > fetch.detail` meldet `can't create`, läuft aber weiter | Diagnose plus abschließende Detailausgabe auf stderr; normaler Fetch-Fehlerpfad | `TestDomainFetcherDetailRedirectFailuresMatchShippedShell/final_write` |
| Fehler beim abschließenden Detail-Write unterscheidet Open- und Write-Fehler | `can't create` bei fehlgeschlagenem Open, `write error` bei Write-/Close-Fehler | Fehlerstufen in `fetchDomainFile` |
| Caller liest Detail mit `cat ... 2>/dev/null || true` und benutzt `${detail:+ - $detail}` | Unverfügbarer Detailpfad ergibt leeren Wert; leere Details erzeugen keinen leeren ` - `-Suffix | `TestDomainFetchDetailSuffixMatchesShellParameterExpansion` |

## Go237-Verifikation

- Vollständige normale Suite: `go test ./... -count=1 -timeout=260s`, Exitcode 0.
- Neue und bestehende Domain-Fetch-/Redirect-Regressionsgruppe mit Race Detector:
  bestanden.
- Vet, Build, Testkompilierung, OpenWrt-Layout, Shell-/LuCI-Syntax,
  amd64/arm64/armv7/MIPSLE-softfloat Cross-Builds und OpenWrt-Install-Staging:
  bestanden.

Vollständiger Race-Gesamtlauf und reale OpenWrt-/NSS-/PPE-Hardwareabnahme
bleiben offen. Diese Matrix belegt nur die beschriebenen Teilverhalten und
keine vollständige Systemparität.
