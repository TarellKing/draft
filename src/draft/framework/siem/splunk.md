# Splunk (SPL) notes

Platform knowledge for assessing rules on Splunk. The Splunk pack is **experimental**: it has been tested
against DRAFT's fake SIEM, not a real Splunk yet. Corrections from real runs are welcome here.

## Query language

- DRAFT runs only its own templated SPL (`search index=… earliest=… latest=… (filter) (condition) | stats …`).
  There is no ad-hoc `draft explore` on Splunk: answer questions with `draft top` and `draft tune`.
- In a `search`, `OR` binds tighter than the implicit `AND`: `A OR B C` means `(A OR B) AND C`. pySigma's
  Splunk backend relies on this.

## Field mapping quirks

- pySigma's `splunk_windows` pipeline keeps Sigma's Sysmon / Windows field names (`Image`, `CommandLine`,
  `ParentImage`). Data parsed by the Splunk Add-on for Sysmon uses the same names; CIM-normalized data uses
  others (`process`, `process_path`, `parent_process`). If coverage shows a field at 0%, map it to the CIM
  name.
- The profile's `index:` can carry more search terms, e.g. `wineventlog sourcetype=XmlWinEventLog`.

## Case sensitivity (robustness)

- Field **values** in `search` match case-insensitively, as Sigma intends. Field **names** are
  case-sensitive.
- `*` wildcards are cheap to evade with path tricks only where the rule anchors on a full path; a rule
  matching `*\certutil.exe` misses a renamed binary unless it also checks `OriginalFileName`.
