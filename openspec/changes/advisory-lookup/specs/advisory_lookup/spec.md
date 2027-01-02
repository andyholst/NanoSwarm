# Advisory lookup

## Purpose

`nanoswarm lookup PACKAGE VERSION [CVE]` answers what is known for a
specific package/version from bounded, HTTPS-only OSV sources. Found,
no-match, and unavailable are distinct; unknown severity or fixed version
is explicit, and neither no-match nor unavailable implies safety.

### Scenario: Lookup classifies found, no-match, and unknown metadata
Given OSV fixture responses with advisories, empty vulns, and missing severity or fixed version
When classify_osv_response runs
Then found results carry id, severity, and fixed version when published, and missing metadata stays unknown; empty or missing vulns is no-match.

### Scenario: Invalid lookup input fails before any network access
Given empty, oversized, or shell-shaped package or version input, or an invalid CVE identifier
When lookup runs
Then it returns an error before any network access.

### Scenario: Unavailable lookups never fabricate findings or claim safety
Given a fetch failure or oversized response
When lookup runs
Then the JSON result has status unavailable, severity and fixed version unknown, and no advisories.

### Scenario: Agent prompts analyze uncovered packages without inferring safety
Given a report with uncovered packages and missing CVE reports
When pentest_prompt runs
Then the prompt covers the uncovered packages, requests package/advisory lookup, and states never infer safety from missing data.
