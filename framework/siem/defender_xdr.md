# Microsoft Defender XDR (KQL, advanced hunting) notes

Platform knowledge for assessing rules on Defender XDR as an EDR target.

## Translation

- DRAFT uses pySigma's **Kusto backend** with its `microsoft_xdr` pipeline. The pipeline picks the table
  from the rule's log source (e.g. `process_creation` → `DeviceProcessEvents`) and maps Sigma fields:
  `Image` → `FolderPath`, `CommandLine` → `ProcessCommandLine`, `OriginalFileName` →
  `ProcessVersionInfoOriginalFileName`, `ParentImage` → `InitiatingProcessFolderPath`.
- The pipeline ships Defender's table schemas, so DRAFT checks fields without querying.
- Some Sigma log sources have **no Defender table**, e.g. `ps_script` (PowerShell Script Block Logging,
  event 4104). Those rules are "unsupported" on this target: a real coverage finding, not an error.

## Query language

- Every query starts with one table name; DRAFT adds `where Timestamp > ago(Nd)` and `take N`.
  Joins, unions, `externaldata`, `evaluate` and management commands are blocked.
- Example for `draft explore`:
  `DeviceProcessEvents | where AccountName == "svc_backup" | summarize hits = count() by DeviceName | top 10 by hits desc`

## Matching behavior (robustness)

- KQL `contains`, `endswith`, `has` and `=~` are **case-insensitive**; `==` and `in` are case-sensitive.
  The same rule that is case-evadable on Elastic ES|QL may not be here. Judge from the translated condition.
- `FolderPath` is the full path of the executable, so `endswith "\\certutil.exe"` still misses a renamed
  copy. `ProcessVersionInfoOriginalFileName` catches renames when the PE metadata is intact.

## Coverage and limits

- `DeviceInfo` lists onboarded devices; DRAFT uses it for the fleet count. Devices that aren't onboarded
  are invisible to every Defender query.
- Advanced hunting keeps 30 days of data and caps results (100k rows) and query time. Aggregations stay
  well inside both.
- Defender may sample or deduplicate some high-volume events (e.g. repeated process events), so hit
  counts can run lower than the SIEM's for the same activity. Note this when comparing targets.
