# Package dashboard bounds

## Purpose

Dashboard sections must stay readable for large or imperfect package reports.
Totals are always preserved; entries are capped and marked truncated rather
than discarding the whole section. Invalid CVE entries are quarantined
individually, and zero findings with uncovered artifacts is never clean.

### Scenario: Large package sections are capped, truncated, and never discarded
Given an Arch report with 300 findings
When dashboard_status renders the section
Then the section remains vulnerable, shows 256 entries, reports total_entries 300 and truncated true, and keeps finding_count 300.

### Scenario: One invalid CVE entry is quarantined without discarding the section
Given a report with one invalid CVE identifier and one valid finding
When dashboard_status renders the section
Then the valid finding renders, quarantined is 1, and unavailable counts the quarantined entry.

### Scenario: Zero findings with uncovered artifacts is not presented as clean
Given an Omarchy report with zero findings and one uncovered artifact
When dashboard_status renders the section
Then status is uncovered, complete is false, and the uncovered count is shown.

### Scenario: Long report paths are bounded and deterministic
Given a report path longer than 256 characters
When dashboard_status renders the section
Then report_path is bounded to 256 characters and the section is not unavailable.
