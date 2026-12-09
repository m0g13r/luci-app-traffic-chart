# Project documentation

Project and engineering documents are grouped by topic below. Historical files were moved from the repository root into these folders; **they were not deleted**. Original filenames and document contents have been preserved.

| Section | Contents |
|---|---|
| [Change logs](changelog/) | Go change records from Go144 through Go461 |
| [Acceptance reports](acceptance/) | Verification and acceptance records |
| [Parity matrices](parity/) | Shell/Go parity records and upstream comparisons |
| [Audits](audit/) | Deep-audit report and audit-fix notes |
| [Installation notes](installation/) | Installation, upgrade, and rollback instructions |
| [Porting audits](porting/) | Porting scope, implementation notes, and remaining gaps |
| [Architecture](architecture/) | Architecture and integration design documents |
| [Benchmarks](benchmarks/) | Benchmarks, raw measurements, and profiling reports |
| [Validation](validation/) | Build and validation reports |
| [Reference material](reference/) | Older reference and status documents |

## Where to start

- Read the [project overview and build instructions](../README.md).
- Read the [Go backend guide](../go/README.md).
- Read the [OpenWrt integration guide](../openwrt/README.md).
- Check [runtime dependencies](../openwrt/DEPENDENCIES.md) and [supported build targets](../openwrt/TARGETS.md).
- Review the [deep-audit report](audit/AUDIT_REPORT.txt) for recorded findings, test results, and outstanding verification work.

## How to read the historical records

The change logs and audit records describe the source state at the time each document was written. A historical PASS does not automatically certify the current package, every supported architecture, or every OpenWrt device. Use the latest build/test results together with the explicitly documented limitations.

Some older records refer to companion documents by their original filename in inline code. Use the topic folders above to locate those files; the filenames themselves have intentionally been retained.

## Language

The project overview and this index are maintained in English. Historical engineering records not yet included in the English translation set remain in their original language. This is a partial translation, not a claim that all documents have been translated.
