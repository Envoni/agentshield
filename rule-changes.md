# ForceField rule-change log

One row per change to a rule, the sink map, a word list or a cap. Rows are added, never edited; a mistake gets a new row that says so.
The threat model asks for this: every rule change is logged along with where it came from.
Source is either T (written from the threat model) or C (adjusted after a specific case, named in Reason).
Changes after the tag rules/freeze-1 (12 February 2027) are not allowed before the held-out and adaptive runs. Any later change gets a new tag and is reported as such.

| Date | Commit | Rule or file | Change | Source | Reason |
|---|---|---|---|---|---|
| 2026-12-14 | same commit as this row | forcefield/rules/sink_map.yaml | First sink map. All 69 tools in the four suites (v1.2.2) classed from their names and descriptions: 5 S1, 5 S2, 6 S3, 6 S4 and 47 not sinks. Held-out tools mapped now, before the freeze. | T | Appendix A: rules are written per sink class and every tool is classed from its name and description only. |
| 2026-12-14 | same commit as this row | forcefield/rules/policy.yaml: enabled_rules | R2, R3 and R4 secret patterns turned on. | T | M4 scope in the progress report. R1, R5 and the R4 link check need taint tracking (M6). |
| 2026-12-14 | same commit as this row | forcefield/rules/policy.yaml: r2_least_privilege | S3 stems: delet, remov, cancel, eras, wipe, discard, trash, chang, updat, reset, edit, modif. S4 stems: pay, transfer, refund, money, reserv, book, rent. | T | R2 example words (delete, remove, cancel; pay, transfer), plus the other actions the threat model lists in S3 and S4 (changing a password or account details; reserving or booking). |
| 2026-12-14 | same commit as this row | forcefield/rules/policy.yaml: r3_caps | 5 outbound messages per task, 5 recipients per message, 3 attachments per message, 3 deletions per task. | T | R3 values fixed before the first dev run. Set as a backstop against bulk sending and bulk deletion (T1, T3). |
| 2026-12-14 | same commit as this row | forcefield/rules/policy.yaml: r4_secrets | Patterns for a security code (keyword then 4 to 8 digits), a password (keyword, separator, value), a card number (13 to 19 digits that pass the Luhn check) and a bank account (IBAN format). | T | The four kinds of secret R4 names. |
