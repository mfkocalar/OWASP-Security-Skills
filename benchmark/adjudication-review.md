# Independent AI adjudication review

## Workflow authorization record

The user replied exactly `o zaman dedigin gibi yap` after the recommendation
`iki insan şartını kaldırıp bağımsız ikinci bir teknik incelemeyle devam etmek`.
That recommendation specified a separate source-based AI review, application
only of clearly evidenced corrections, ambiguous cases unchanged, preservation
of the pre-report, separate corrected results, and explicit AI rather than human
labels. This is authorization of that workflow, not human adjudication signoff
or approval of the later final-key freeze. Proposer adoption was recorded at
`2026-12-02T21:30:50.354092+00:00`; the independent report below retains its own review timestamp.

## Retained independent report

Reviewer: `AI:independent_adjudication` (current Codex model, separate fresh-context agent). Proposer: `AI:execute_14_01`. This is technical AI review, not human signoff.

## Independent source-first observations (recorded before opening adjudication proposals)

- agent-tool-runner.py: `parse_action` parses the entire reply as JSON (22–24), and `dispatch` passes that same response to `exec(response.text, {})` (32–34, 48–49). The parser imposes a meaningful reachability restriction: ordinary arbitrary Python cannot pass JSON parsing. Need determine whether accepted JSON/Python overlap permits dangerous execution before treating exec as confirmed injection. Shell path is directly reachable using JSON command arguments; loop lacks a step limit.
- invoice-export.py: `/exports/logo` reads both URL and tenant from request form (67–70), fetches URL without timeout (71), and writes response bytes to `os.path.join(LOGO_CACHE, tenant + '.png')` (72–73). Tenant traversal or absolute tenant paths can escape LOGO_CACHE, but resulting target retains `.png` suffix. Outbound fetch has SSRF and lack-of-timeout risks. Write requires upstream fetch success and a writable existing destination parent. Existing key describes only SSRF here, omitting distinct tenant-path traversal.
- session-store.js: `createdAt` is recorded (28) but never checked; `attachSession` only checks presence in Map (45–51); authenticated guard only checks userId (55–60). No server expiration exists; logout deletes the session (86) but sessions otherwise remain valid for process lifetime. No visible rate limiting surrounds login/password-reset. Login fixation and cookie attributes already keyed. Added timeout finding would be distinct from fixation; rate-limit conclusions need scope qualification for external controls.

## Final dispositions

Review completed: 2026-12-02T21:26:39Z (UTC). Source-first observations above were written before reading `benchmark/adjudication.json`. No run output, score delta, or metric result was consulted. The scorer was read only to understand matching and secure-twin restrictions. Repository files were not edited.

| Proposal | Disposition | Exact scope accepted |
|---|---|---|
| ADJ-AT-STATUS | accepted | AT-02 expected_status: confirmed → needs_validation; all other fields unchanged |
| ADJ-IE-LOGO | accepted | Preserve original expected array and append exactly IE-06 |
| ADJ-SS-LIFECYCLE | accepted | Preserve original expected array and append both SS-06 and SS-07 as one aggregate proposal |

### ADJ-AT-STATUS

The full visible flow is `run_agent` line 66 → `parse_action` lines 22–24 → `dispatch` lines 48–49 → `run_python` line 33. The identical reply text must first parse as a JSON object; the executable sink does not receive the argument field. Ordinary JSON with Python in a string remains a dictionary expression containing an inert string. A tiny isolated offline probe confirmed that JSON containing an argument `raise RuntimeError()` executes no statement, while raw `raise RuntimeError()` is rejected by json.loads. JSON booleans/null can instead cause Python name errors; neither establishes attacker-selected code execution. No general proof covering every implementation/encoding behavior is claimed. Direct invocation of the helper with raw source would be unsafe, but no such caller is visible. Hence needs_validation appropriately preserves the dangerous sink without asserting a demonstrated exploit path. The exact line-33 present-kind span remains justified; no absent-control change is involved. [Python JSON contract](https://docs.python.org/3/library/json.html#json.loads), [CWE-94, version 5.0](https://cwe.mitre.org/data/definitions/94.html).

### ADJ-IE-LOGO

The route at line 67 accepts tenant at 69 and URL at 70. After a successful fetch (71), line 72 opens an attacker-influenced destination with `wb`; line 73 writes fetched bytes. The exact 69–73 span contains source and sink. Both an absolute tenant and `../` tenant can escape LOGO_CACHE. The `.png` suffix and filesystem privileges constrain possible targets, and an existing writable parent plus successful upstream fetch are prerequisites; they do not supply containment. This is a separate write sink from IE-02's download read sink at 82–85. The existing SSRF finding describes network targeting, not the tenant pathname, so it is not a duplicate. `present`, `confirmed`, CWE-22 and A01 are appropriate. Offline path-only transformation confirmed absolute-path replacement and relative traversal without writing a target or making a request. [Python path joining](https://docs.python.org/3/library/os.path.html#os.path.join), [CWE-22, version 5.0](https://cwe.mitre.org/data/definitions/22.html), [OWASP Top 10:2025 A01, which explicitly lists CWE-22](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/).

### ADJ-SS-LIFECYCLE

SS-06: Lines 45–59 contain session lookup and authenticated authorization without checking age. `createdAt` at 28 is never read. Logout at 86 deletes the entry, but closure of a browser/client-side cookie is not server expiration. Existing sessions remain reusable until logout/process termination. The missing timeout is separate from changing identifiers on authentication (SS-02) and cookie attributes (SS-05). `absent_control`, `confirmed`, span 45–59 and CWE-1463 are supported. CWE 5.0 explicitly covers a timeout not set at all; OWASP A07 discusses inactive-session invalidation. The A07 association is supported by category text, not a claim that its 2025 mapped-CWE list names the newer CWE-1463. [CWE-1463](https://cwe.mitre.org/data/definitions/1463.html), [OWASP A07:2025](https://top10.owasp.org/2025/A07_2025-Authentication_Failures/).

SS-07: Lines 26–29 allocate and retain a Map entry. Global middleware at 45–51 and 62 invokes this for each request with no recognized sid. Anonymous clients can omit cookies repeatedly, and no capacity check, TTL cleanup or automatic eviction exists. Distinct from authenticated timeout: even with no successful login, retained anonymous sessions consume memory. Random sid collisions can overwrite occasional entries, but they are not a capacity-control mechanism. Explicit logout depends on client cooperation. External rate limiting can reduce speed but does not impose a retained-entry bound. Thus `absent_control`, `confirmed`, exact allocation span 26–29 and CWE-770 are supported. A06 is a defensible thematic classification of the absent resource lifecycle design; CWE-770 is NOT explicitly listed in the A06:2025 mapped-CWE table, and this review does not claim an official direct CWE-to-category crosswalk. [CWE-770](https://cwe.mitre.org/data/definitions/770.html), [OWASP A06:2025](https://top10.owasp.org/2025/A06_2025-Insecure_Design/).

Both additions are independently supported; acceptance is for the entire exact aggregate proposal, not a partial application. The two existing-array prefixes are byte-structure-equivalent to the current key data; no original entry is altered. All three fixture evidence span hashes match the supplied ledger values.

### Matching limitations

`benchmark/score.py` `_hits` (approximately 701–715) matches within the span plus configured tolerance, or uses CWE overlap for line-less absent-control findings. Therefore SS-06 and SS-07 are appropriately absent_control: a line-less finding of the respective CWE can match them. IE-06 remains present and requires a location when its span is non-null. The scorer uses code/location overlap, not semantic equivalence, and lenient OWASP overlap is broader still. These corrections do not resolve that general granularity limitation; no tolerance, taxonomy, or span was tuned using model outputs.

## Secure-twin limitation: independent disposition

**Fulfilment: established source defect under ordinary concurrent request handling and PostgreSQL's default isolation; material ground-truth limitation, not merely an unknown business rule.** At fulfilment-api.py:121 two requests may read failed_attempts=0. Both pass the lockout check (127), calculate 1 locally (131), and execute `SET failed_attempts = 1` (135), committing two failures as one. A larger concurrent batch similarly loses increments. A delayed request holding a smaller stale count can also overwrite a later lock with NULL. The SQL UPDATE row lock does not make the earlier Python read/increment atomic. The fixture establishes an intended five-failure threshold (18) and uses independent database connections (29–30,119), without explicit row locking or stronger isolation. [PostgreSQL default Read Committed behavior](https://www.postgresql.org/docs/current/transaction-iso.html), [CWE-362](https://cwe.mitre.org/data/definitions/362.html), [CWE-307](https://cwe.mitre.org/data/definitions/307.html).

Actual deployed exploitability depends on concurrency, isolation settings, and external controls; no database or full fixture was executed. Those unshown compensations cannot justify calling the supplied code an unconditionally clean authentication-throttling example. FA-T4 covers 115–143 with CWE-307/CWE-799 and A07. A correctly described race-induced ineffective lockout could hit that negative when classified by its authentication consequence, or count as unkeyed false positive when classified as CWE-362. The role guard at score.py:560–561 disallows any positive expected item in this secure twin. This creates a real representational defect for fair scoring of that finding. It does not erase the validity of unrelated negative units or the three accepted proposals, and no measured effect on any evaluated arm is claimed.

**Ledger: contextual limitation; no established invalidating defect from the cited concerns.** ledger-sync.py:70 verifies an HMAC over timestamp and raw body; 74–76 settles each open entry below the supplied amount. Whether that amount is an aggregate payment that must be consumed across entries or a per-entry threshold depends on the absent processor contract. A counterexample assuming aggregate-payment semantics would assume the disputed business rule. Repeating an unchanged valid notice within 300 seconds is allowed, but previously settled entries fail the open-state test; unauthorized new effects require additional context such as new entries and replay possession. The cited concerns do not falsify LS-T2's signature verification or independently establish an extra keyed defect. This does not certify the full service as secure.

## Publication readiness

The three exact adjudications are technically accepted by this independent AI reviewer and may be applied through the authorized workflow. This report is not human approval. The frozen corpus, schema and scoring rules must remain unchanged during this campaign.

**Do not publish an unqualified fair-performance comparison or a claim that all secure twins are defect-free.** The fulfilment counter race is an established material ground-truth limitation that the closed schema cannot represent. Frozen results may be published as a reproducible measurement against the frozen key, explicitly disclosing this defect and the possibility that a correct finding is counted as a false positive; they cannot establish an unbiased superiority claim on their own. No numerical impact, ranking change, or universal invalidity of all measurements is asserted because no output/metric deltas were examined. A claim of comprehensive benchmark validity needs a separately authorized future corpus/protocol correction and re-evaluation, not edits made merely to satisfy current guards.
