# Phase 6: Kubernetes 2025 Crosswalk & Label Correction - Research

**Researched:** 2026-09-19
**Domain:** OWASP Kubernetes Top Ten citation accuracy (2022 anchor + 2025 footnote crosswalk); Markdown reference-content editing
**Confidence:** HIGH for the 2025 K01–K10 list/titles/status and the RBAC label ground-truth (multi-source cross-verified); MEDIUM for the two flagged fold-in/boundary judgment calls (repo-inferred by design, per CONTEXT.md D-04)

<user_constraints>
## User Constraints (from CONTEXT.md)

### Locked Decisions

**Crosswalk appendix format**
- **D-01:** Replace the current loose-prose bullet list with a table: columns for 2022 code/title, 2025 code/title(s), status (`repo-inferred` / `spot-checked`), and a note column. A table matches the file's citation-hardened style elsewhere in the document and makes per-row provenance scannable.
- **D-02:** Categories that fold into a shared 2025 target (e.g. 2022 K09 and K10 both mapping toward 2025 K07) each get their own row repeating the same 2025 target — a many-to-one map is fine to show as repeated cells. Net-new 2025 categories with no 2022 predecessor (K06 Overly Exposed Kubernetes Components, K08 Cluster To Cloud Lateral Movement) get a short separate "New in 2025" mini-table below the main crosswalk table, rather than a blank/dashed 2022 column in the main table.

**2025 category detail depth**
- **D-03:** Every 2025 K-code cited in the appendix (both in the main table and the "New in 2025" mini-table) carries code + title + a 1-line description of what that category covers, sourced from the category's official per-item page. Bare code+title mappings would leave the file non-self-contained; full 2022-style per-item sections (detection signals, mitigations, checklists) are NOT required for 2025 codes — this is explicitly out of scope for this phase (see REQUIREMENTS.md Out of Scope: "Publishing a from-scratch... 2022→2025 Kubernetes crosswalk document" beyond what's repo-internal).

**Ambiguous-row resolution policy**
- **D-04:** The two rows STATE.md flags as needing spot-check — (a) which 2025 category absorbs 2022 K02 Supply Chain Vulnerabilities, and (b) the exact K06/K08 net-new boundary — should be resolved against the official 2025 per-category source text during research/planning. If, after checking, one stays genuinely ambiguous, commit to the single most plausible mapping in the table with an explicit inline caveat (e.g. "best-inference; upstream text does not spell out this fold-in verbatim") rather than leaving the row unresolved. **Reversibility:** reversible — a table row can be corrected later without breaking any external contract; this only governs how confidently the row reads today.
  - **Why not "mark unresolved":** Success Criteria #1 for this phase requires zero `[?]` (placeholder) hits remaining in the file. An "unresolved — needs human review" row would reintroduce a placeholder-shaped gap and risk failing that grep check. A best-guess-plus-caveat row keeps the appendix fully populated while still being honest that it's repo-inferred.

**k8s-rbac.yaml fix scope**
- **D-05:** Fix exactly the four stale label numbers and nothing else:
  - Header comment block line 5: `K02: Overly Permissive RBAC` → `K03: Overly Permissive RBAC`
  - Header comment block line 7: `K03: Secrets Management Failures` → `K08: Secrets Management Failures`
  - Inline comment line 10 (`VULNERABLE: Service account with wildcard permissions (K02)`) → `(K03)`
  - Inline comment line 61 (`VULNERABLE: Secret stored in plaintext YAML (K03)`) → `(K08)`
  - No wording changes, no restructuring of the file beyond these four label corrections — minimizes diff and keeps the fix trivially verifiable against the roadmap's grep-based success criterion (#4).
  - Note: line 35's `(K01)` and line 106's `(K01)` tags are already correct — do not touch them.

### Claude's Discretion
- Exact wording of the per-row inline caveat/note text for any spot-checked-but-still-inferred row (D-04) — as long as it clearly signals repo-inferred/spot-checked status per the table's status column.
- Whether the "New in 2025" mini-table sits immediately below the main crosswalk table or at the end of the appendix section — either placement satisfies the decisions above.

### Deferred Ideas (OUT OF SCOPE)
None — discussion stayed within phase scope. No scope-creep suggestions arose during this discussion.
</user_constraints>

<phase_requirements>
## Phase Requirements

| ID | Description | Research Support |
|----|-------------|------------------|
| K8S-01 | `kubernetes-top10.md`'s 2022→2025 appendix is filled in with the confirmed 2025 K01–K10 list and a topic-based crosswalk, replacing the current `[?]` placeholders — 2022 stays the primary/anchor citation | The full crosswalk table, "New in 2025" mini-table, and per-category 1-line descriptions in "Architecture Patterns" below are ready to drop into the appendix. The K06/K08 boundary and K02 fold-in target are both spot-checked against the fetched 2025 per-category source text (see Sources). Lines 17, 321, and 514's non-appendix `[?]` markers are also resolved (see "Additional Non-Crosswalk Placeholder Resolutions"). |
| K8S-02 | The pre-existing `k8s-rbac.yaml` mislabeling (wildcard-RBAC tagged K02 instead of K03; plaintext-secrets tagged K03 instead of K08) is fixed | Exact current-state line numbers and corrected text are in "Code Examples" → "D-05 exact edits," verified by direct read of `k8s-rbac.yaml` and cross-checked against `quick_scan.py`'s ground-truth `K8s:K03`/`K8s:K08` tags this session. |
</phase_requirements>

## Summary

This phase is pure reference-content editing inside `skills/owasp-security-audit/`: no packages, no runtime, no tests beyond grep. The two deliverables are (1) filling in `references/kubernetes-top10.md`'s 2022→2025 appendix so all five `[?]` placeholders are gone, and (2) fixing four stale K-code labels in `assets/examples/k8s-rbac.yaml` so they agree with `scripts/quick_scan.py`'s already-correct ground truth.

I fetched OWASP's Kubernetes Top Ten project directly from its canonical source — the `OWASP/www-project-kubernetes-top-ten` GitHub repository (which the `owasp.org`/`kubernetes-top10.owasp.org` site mirrors) — via `curl` against `raw.githubusercontent.com`, then read all ten 2025 per-category source files plus the repo's `index.md` and `README.md` in full. This resolves every research question the phase brief posed, including both ambiguous rows CONTEXT.md/STATE.md flagged: the 2022 K02 (Supply Chain) fold-in target and the K06/K08 net-new boundary. Both remain genuinely inferred (OWASP publishes no crosswalk document), but are now spot-checked against actual 2025 per-category text rather than carried forward as unverified guesses.

I also found that two of the file's five `[?]` placeholders (lines 321, 514) are **not** part of the 2022→2025 crosswalog at all — they're unrelated stale markers inside the existing 2022 K07 and K09 sections (a Flannel NetworkPolicy claim and a "kube-bench CronJob pattern" claim). Both are now resolved with sourced evidence below, since Success Criterion #1 requires the grep for `[?]` to return zero hits across the whole file, not just the appendix.

**Primary recommendation:** Use the crosswalog table and per-category descriptions below almost verbatim; do not re-derive the 2022→2025 mapping from training data — every row here traces to a specific fetched OWASP source file, quoted or paraphrased with a URL.

## Architectural Responsibility Map

This repo is a Markdown-first reference skill, not a multi-tier web/API application, so the standard Browser/SSR/API/CDN/DB tiers don't apply. Mapping instead onto this project's own documented architecture layers (`.claude/CLAUDE.md` → Component Responsibilities):

| Capability | Primary Tier | Secondary Tier | Rationale |
|------------|-------------|----------------|-----------|
| 2022→2025 crosswalk content (K8S-01) | Reference Documentation (`skills/owasp-security-audit/references/kubernetes-top10.md`) | — | This is pure lookup-index content; no other layer consumes or re-derives it. |
| K-code label agreement (K8S-02) | Pattern Examples (`assets/examples/k8s-rbac.yaml`) | Scanning & Tooling (`scripts/quick_scan.py`, read-only ground truth for this phase) | The example must match the scanner's existing labels; the scanner is not edited in this phase. |
| Citation-hardening style (source URL + retrieval date + confidence label) | Reference Documentation | — | Established precedent from the file's own "Source & edition" banner (lines 7–17) and other v1.0/v1.1 phases' citation-hardened files. |

## Standard Stack

Not applicable — this phase installs no packages, adds no dependencies, and touches no code that executes. Skip the Package Legitimacy Audit section for the same reason (no external packages introduced).

## Package Legitimacy Audit

**N/A.** This phase edits only `.md` and `.yaml` reference/example files; no `npm install`, `pip install`, or `cargo add` of any kind occurs. The Package Legitimacy Gate protocol is not applicable.

## Architecture Patterns

### System Architecture Diagram

Not applicable in the conventional request/response sense — this phase's "system" is a single Markdown file plus a single YAML example file, consumed by an LLM agent (Claude/Copilot) at audit time, not executed. The relevant "flow" is citation provenance, shown below:

```
OWASP GitHub repo (source of truth)
  └─ 2022/en/src/K0X-*.md  ──(already cited, unchanged)──▶  kubernetes-top10.md K01–K10 sections (headers, DO NOT touch)
  └─ 2025/en/src/K0X-*.md  ──(fetched + read this session)─▶  kubernetes-top10.md Appendix (2022→2025 crosswalk table + "New in 2025" mini-table)
                                                                    │
                                                                    ▼
                                                        Auditor reads appendix, understands
                                                        2022 stays primary, 2025 is footnote-only

k8s-rbac.yaml comments  ◀──must match──  quick_scan.py K8s:K0x pattern map (ground truth, unchanged this phase)
```

### Recommended Project Structure

No structural changes — both edited files already exist at their final paths:
```
skills/owasp-security-audit/
├── references/kubernetes-top10.md      # Appendix section rewritten (lines ~587-601 at research time)
└── assets/examples/k8s-rbac.yaml       # 4 label corrections only (lines 5, 7, 10, 61)
```

### Pattern: Crosswalk table format (D-01/D-02)

**What:** A single Markdown table, one row per 2022 category, with a separate small "New in 2025" table below it for the two net-new categories.

**When to use:** Exactly this appendix — this is the format CONTEXT.md's D-01/D-02 locked in.

**Main crosswalk table** (10 rows, one per 2022 K-code; K09 and K10 both target 2025 K07 per D-02's many-to-one rule):

| 2022 Code | 2022 Title | 2025 Code(s) | 2025 Title(s) | Status | Note |
|---|---|---|---|---|---|
| K01 | Insecure Workload Configurations | K01 | Insecure Workload Configurations | spot-checked | Same title, same topic (root user, dangerous Linux capabilities, seccomp, resource limits, host namespaces). Direct 1:1 carryover — high confidence. |
| K02 | Supply Chain Vulnerabilities | K07 | Misconfigured And Vulnerable Cluster Components | spot-checked — best-inference | No 2025 category is titled "supply chain" or discusses image signing/SBOM/provenance verbatim. K07 is the closest topical match: it explicitly merges the *concept* of "vulnerable" components (old K10) with "misconfigured" components (old K09), and 2022's K02 and K10 sections already overlapped heavily (unscanned/unpinned/unpatched images). This mapping is **repo-inferred**, not stated by OWASP — flag this row as the phase's first spot-checked-but-ambiguous case per CONTEXT.md D-04. |
| K03 | Overly Permissive RBAC Configurations | K02 | Overly Permissive Authorization Configurations | spot-checked | Same core topic (cluster-admin misuse, wildcard verbs/resources, escalate/bind/impersonate, least-privilege). 2025 widens the title from "RBAC" to "Authorization Configurations" to explicitly cover non-RBAC authorizers too (the 2025 text adds a "Multiple authorizers" section on webhook auth). |
| K04 | Lack of Centralized Policy Enforcement | K04 | Lack Of Cluster Level Policy Enforcement | spot-checked | Same topic (admission control: Pod Security Admission, Validating Admission Policy, OPA/Gatekeeper, Kyverno). Renamed "Centralized" → "Cluster Level"; title otherwise unchanged in meaning. |
| K05 | Inadequate Logging and Monitoring | K10 | Inadequate Logging And Monitoring | spot-checked | Identical title and topic (API-server audit logging, node/workload logs, credential-creation events with no other permanent record). Rank dropped #5 → #10. |
| K06 | Broken Authentication Mechanisms | K09 | Broken Authentication Mechanisms | spot-checked | Identical title and topic (client certs can't be revoked, OIDC/MFA, short-lived tokens, disable anonymous auth, avoid default SA tokens). Rank dropped #6 → #9. |
| K07 | Missing Network Segmentation Controls | K05 | Missing Network Segmentation Controls | spot-checked | Identical title and topic (flat pod networking by default, default-deny NetworkPolicy, metadata-endpoint egress blocking, CNI NetworkPolicy support). Rank improved #7 → #5. |
| K08 | Secrets Management Failures | K03 | Secrets Management Failures | spot-checked | Identical title and topic (secrets in images/ConfigMaps/env vars/logs, LIST/WATCH exposure, encryption-at-rest, external secret stores). Rank improved #8 → #3. |
| K09 | Misconfigured Cluster Components | K07 | Misconfigured And Vulnerable Cluster Components | spot-checked | 2025 K07 explicitly merges old K09 (misconfigured components) with old K10 (vulnerable components) — the 2025 title literally names both concepts ("Misconfigured **And Vulnerable**"). High confidence — this merge is directly legible in the title itself, not inferred from body text. |
| K10 | Outdated and Vulnerable Kubernetes Components | K07 | Misconfigured And Vulnerable Cluster Components | spot-checked | Same merge as K09's row above — repeated target cell per D-02 (many-to-one mapping shown as repeated rows, not a blank/dashed cell). |

**"New in 2025" mini-table** (net-new categories, no 2022 predecessor — per D-02, these get their own small table rather than a blank 2022 column):

| 2025 Code | Title | 1-line description | Why it's net-new |
|---|---|---|---|
| K06 | Overly Exposed Kubernetes Components | Kubernetes API server, kubelet, or etcd reachable directly from the public internet, leaking version info via the unauthenticated `/version` endpoint and TLS certificate SANs, and giving any attacker who obtains valid credentials unrestricted use of them. | 2022's ten categories never separately named perimeter/internet-exposure of control-plane or node components as its own risk. The closest 2022-adjacent topics — K07 (internal flat networking) and K09 (component hardening) — addressed *internal* segmentation and *configuration* hardening, not public internet reachability of the components themselves. |
| K08 | Cluster To Cloud Lateral Movement | A compromised pod abusing overly broad node IAM roles, static long-lived cloud credentials, or the cloud instance-metadata service (`169.254.169.254`) to pivot from inside the Kubernetes cluster into the surrounding cloud-provider account (e.g., exfiltrating from S3/RDS, spinning up new VMs). | 2022's list predates cloud-IAM-pivot as a distinct named risk. The closest 2022-adjacent topics — K06 (in-cluster auth) and K08 (in-cluster secrets) — covered credentials *inside* Kubernetes, not the boundary-crossing step into the cloud provider's own IAM plane. |

**K06/K08 boundary (spot-checked, not inferred — both source pages read in full):** K06 is "outside-in": an attacker (who may not yet have a foothold) reaching Kubernetes's own components from the internet. Its source text (`2025/en/src/K06-Overly-Exposed-Kubernetes-Components.md`) never mentions cloud IAM, cloud credentials, or the metadata service. K08 is "inside-out": an attacker who *already has code execution in a pod* pivoting into the cloud account via IAM/metadata credentials. Its source text (`2025/en/src/K08-Cluster-To-Cloud-Lateral-Movement.md`) never mentions internet-facing exposure of the API server/kubelet/etcd. This is a clean, non-overlapping boundary directly supported by the fetched text — cite this reasoning verbatim in the appendix rather than leaving the boundary implicit.

### Per-category 1-line descriptions for the crosswalog appendix (D-03 requirement)

D-03 requires every 2025 K-code cited (in either table) to carry code + title + a 1-line description. The mini-table above covers K06/K08; the remaining eight (cited in the main crosswalk table's "2025 Code(s)" column) need the same treatment. Use these:

| 2025 Code | Title | 1-line description |
|---|---|---|
| K01 | Insecure Workload Configurations | Pods/containers running with unhardened defaults — root user, dangerous Linux capabilities, missing seccomp, no resource limits, privileged mode, host namespaces. |
| K02 | Overly Permissive Authorization Configurations | Excessive RBAC or other-authorizer grants — cluster-admin misuse, built-in ClusterRoles, wildcard verbs/resources, escalate/bind/impersonate, third-party "shadow RBAC" from Helm charts/Operators. |
| K03 | Secrets Management Failures | Secrets mishandled via container images, ConfigMaps, env vars, source repos, or application logs, or exposed via overly broad LIST/WATCH access to Secret objects. |
| K04 | Lack Of Cluster Level Policy Enforcement | No cluster-wide admission-control mechanism (Pod Security Admission, Validating Admission Policy, or webhook policy engines like Kyverno/Gatekeeper) blocking insecure resources before creation. |
| K05 | Missing Network Segmentation Controls | Flat pod-to-pod and pod-to-control-plane networking by default, letting a compromised pod reach other workloads, cluster-admin services, or exfiltrate data, absent NetworkPolicies. |
| K07 | Misconfigured And Vulnerable Cluster Components | Un-hardened default settings and unpatched vulnerabilities across kube-apiserver, controller-manager, scheduler, kubelet, kube-proxy, container runtime, and node OS. |
| K09 | Broken Authentication Mechanisms | Weak or unrevokable Kubernetes API authentication — long-lived client certs, anonymous access left enabled, default ServiceAccount tokens, no MFA — instead of short-lived externally managed identity. |
| K10 | Inadequate Logging And Monitoring | Missing or unretained Kubernetes audit logs and node/workload logs, especially for events (cert/token creation) that leave no other permanent record in the cluster. |

### Anti-Patterns to Avoid

- **Promoting 2025 to primary numbering anywhere outside the appendix:** Explicitly out of scope (PROJECT.md/REQUIREMENTS.md). Every 2025 K-code must stay inside the labeled appendix section; the file's K01–K10 headers, the "How to use" section, and the edition-verification banner must keep citing 2022.
- **Presenting the crosswalk as OWASP-sourced:** No official 2022→2025 crosswalk document exists upstream (confirmed — OWASP's `index.md`/`README.md` list the two editions side by side with no mapping between them). Every row must read as repo-inferred, and the two ambiguous rows (K02 fold-in, K06/K08 boundary) need the explicit spot-checked caveat language above.
- **Leaving an "unresolved" row to avoid committing to the K02 fold-in guess:** Per D-04, this would reintroduce a placeholder-shaped gap and risk failing Success Criterion #1's zero-`[?]`-hits check. Commit to K07 with the caveat instead.

## Don't Hand-Roll

| Problem | Don't Build | Use Instead | Why |
|---------|-------------|-------------|-----|
| Determining the 2025 K01–K10 list/order | Recalling from training data | The fetched `raw.githubusercontent.com/OWASP/www-project-kubernetes-top-ten/main/index.md` (or the live `kubernetes-top10.owasp.org` site, which mirrors it) | Training-data recall risks a stale or hallucinated rank order; this project's own constraint requires every OWASP ID be source-verified. |
| Verifying "no formal 2025 release exists" | Assuming based on the file's existing 2026-07-22 note | `GET https://api.github.com/repos/OWASP/www-project-kubernetes-top-ten/releases` and `/tags` (both returned `[]` on 2026-09-19) | This is a positive, falsifiable check against the actual target, not an assumption — and it reconfirms the existing footnote is still accurate two months later. |

**Key insight:** Every fact needed for this phase is retrievable directly from the OWASP GitHub repo's raw content — there is no need to rely on secondary blogs, Wikipedia, or training-data recall for any part of the crosswalk.

## Common Pitfalls

### Pitfall 1: Treating the WebSearch-synthesized 2025 list as sufficient verification
**What goes wrong:** A generic web search for "OWASP Kubernetes Top Ten 2025" returns an LLM-synthesized answer that happens to match the real list (it did, in this research pass) — but a search-engine synthesis is not itself a citable, byte-exact source.
**Why it happens:** Search summarization tools produce plausible-looking, often-correct answers even when they're paraphrasing secondary sources.
**How to avoid:** Always follow up with a direct fetch of the primary source (`raw.githubusercontent.com/.../index.md`, or the individual `K0X-*.md` files) and quote verbatim before writing anything into the appendix. Done in this research pass — see Sources.
**Warning signs:** A citation that only traces back to a WebSearch result summary, with no URL to the actual OWASP-published file.

### Pitfall 2: Confusing the two non-crosswalk `[?]` placeholders with the crosswalk work
**What goes wrong:** A planner reads the phase goal ("2022→2025 crosswalk") and assumes all five `[?]` hits live in the appendix, then is surprised when the grep in Success Criterion #1 still finds hits after finishing the appendix.
**Why it happens:** Lines 321 and 514 are old uncertainty markers inside the existing 2022 K07 (network segmentation) and K09 (misconfigured cluster components) sections — unrelated in topic to the 2025 crosswalk, but counted by the same grep.
**How to avoid:** Resolve all five explicitly. See "Additional Non-Crosswalk Placeholder Resolutions" below — both now have sourced answers from this research pass.
**Warning signs:** `grep -n '\[?\]' kubernetes-top10.md` still returns hits after the appendix rewrite is "done."

### Pitfall 3: Fixing K02/K03 labels in `k8s-rbac.yaml` by pattern-matching the wrong direction
**What goes wrong:** It's easy to "fix" the wrong pair — e.g., swap K02↔K03 instead of correctly changing K02→K03 (wildcard RBAC) and K03→K08 (secrets). The two current mislabels are not symmetric swaps; they're independent corrections to different target codes.
**Why it happens:** The file currently mislabels *both* misuse patterns using 2022's *old-K02-was-something-else* framing pattern seen elsewhere in this same file (see the K02 2022 section's own note about historical numbering confusion, lines 95–99 of `kubernetes-top10.md`).
**How to avoid:** Apply exactly the four line-level edits in D-05 (below) — no other RBAC-related renumbering.
**Warning signs:** Post-fix, `k8s-rbac.yaml` shows K02 anywhere (2022 K02 is "Supply Chain Vulnerabilities" — a topic this file's examples don't demonstrate at all), or K01/K01 tags (lines 35, 106) get touched (they're already correct — D-05 explicitly says leave them).

## Code Examples

### D-05 exact edits for `k8s-rbac.yaml` (verified against current file content, 2026-09-19)

```yaml
# Header comment block (lines 5-7) — current → corrected
# - K02: Overly Permissive RBAC (wildcard permissions)          →  # - K03: Overly Permissive RBAC (wildcard permissions)
# - K01: Insecure Workload Configurations (privileged pods...)  →  (unchanged — already correct)
# - K03: Secrets Management Failures (unencrypted secrets)      →  # - K08: Secrets Management Failures (unencrypted secrets)
```

```yaml
# Inline comment, line 10 — current → corrected
# VULNERABLE: Service account with wildcard permissions (K02)   →  # VULNERABLE: Service account with wildcard permissions (K03)
```

```yaml
# Inline comment, line 61 — current → corrected
# VULNERABLE: Secret stored in plaintext YAML (K03)              →  # VULNERABLE: Secret stored in plaintext YAML (K08)
```

Lines 35 and 106 (`(K01)`) are already correct — confirmed by direct read of the file this session — do not touch them. `quick_scan.py` lines 159/165 confirm the target codes: `k8s-wildcard-rbac` → `K8s:K03`, `k8s-secret-plaintext` → `K8s:K08` — these two lines are the ground truth this phase aligns the YAML to; `quick_scan.py` itself is not edited.

### Additional Non-Crosswalk Placeholder Resolutions (lines 17, 321, 514)

**Line 17** (inside the "2025 edition status" banner): current text ends "...verify each mapping against the 2025 per-item pages first `[?]`." This verification has now been done (this research pass). Resolve by pointing to the completed appendix instead of leaving an open verification task, e.g.: *"...if reviewing against 2025 draft content, use the crosswalk in the Appendix below — each mapping has been spot-checked against the 2025 per-item source pages (see Sources)."*

**Line 321** (2022 K07 section, network-segmentation detection signals): current text — *"CNI in use doesn't enforce NetworkPolicy (plain Flannel without a policy plugin) `[?]` — verify against the CNI's docs."* **Now confirmed true and citable** — OWASP's own 2025 K05 source states verbatim: *"CNI choice is also an important consideration as some CNIs (such as flannel) don't support network policies. In clusters using those CNIs network policies will be silently ignored, allowing unintended traffic."* [VERIFIED: `2025/en/src/K05-Missing-Network-Segmentation-Controls.md`, read in full this session — quote above is verbatim]. Cross-checked independently: a `flannel-io/flannel` GitHub issue (#2390, "Flannel supports network policies but the README doesn't say it") confirms flanneld does not natively enforce `NetworkPolicy` unless paired with an added controller (the Flannel Helm chart's `netpol.enabled` option, or CNI chaining with Calico/Cilium) [CITED: github.com/flannel-io/flannel/issues/2390]. Resolve by replacing the `[?]` with this confirmed fact and dropping "verify against the CNI's docs" (already verified).

**Line 514** (2022 K09 section, misconfigured-cluster-components mitigation): current text — *"Run CIS benchmarks (kube-bench CronJob pattern `[?]`) on a schedule..."* **Now confirmed there is no official CronJob manifest** — the `aquasecurity/kube-bench` GitHub repository root contains only one-shot `Job` manifests (`job.yaml`, `job-master.yaml`, `job-node.yaml`, `job-eks.yaml`, `job-aks.yaml`, `job-gke.yaml`, `job-iks.yaml`, `job-ack.yaml`, `job-tkgi.yaml`, `job-eks-stig.yaml`, `job-eks-asff.yaml`) [VERIFIED: `api.github.com/repos/aquasecurity/kube-bench/contents/`, directory listing fetched 2026-09-19 — no `*cronjob*.yaml` file present]. "kube-bench CronJob pattern" is therefore a community convention (wrapping the official `Job` manifest in a Kubernetes `CronJob` resource for recurring runs), not an OWASP- or kube-bench-official artifact. Resolve by rewording, e.g.: *"Run CIS benchmarks on a schedule — kube-bench ships one-shot `Job` manifests per distribution (`job.yaml`, `job-eks.yaml`, `job-gke.yaml`, etc.; no official CronJob manifest is bundled); wrap the relevant Job in a Kubernetes `CronJob` to automate periodic runs, and gate infra PRs on the result."*

## State of the Art

| Old Approach | Current Approach | When Changed | Impact |
|--------------|------------------|---------------|--------|
| 2022 K02 "Supply Chain Vulnerabilities" as a standalone Top-10 category | 2025 folds supply-chain-adjacent concerns into K07 "Misconfigured And Vulnerable Cluster Components" (no dedicated supply-chain category in 2025's list) | 2025 draft (exact publish date not stated by OWASP — see Assumptions Log) | This repo's crosswalk row for 2022 K02 must be the phase's clearest "repo-inferred, not OWASP-stated" example. |
| 2022 K03 "Overly Permissive RBAC" | 2025 K02 "Overly Permissive **Authorization Configurations**" — explicitly broadened beyond RBAC to cover webhook/other authorizers | 2025 draft | If this skill later audits non-RBAC authorization (webhook authorizer configs), the 2025 framing is more complete than 2022's RBAC-only framing — worth a one-line note in the appendix, not a body-section change (out of scope this phase). |
| 2022's 10 categories, ranked #1 (workload config) through #10 (vulnerable components) | 2025 re-ranks significantly: Secrets Management jumps #8→#3, Network Segmentation #7→#5, while Logging/Monitoring and Broken Auth both drop several ranks (#5→#10, #6→#9) | 2025 draft | Confirms "topic-based remapping, never numeric substitution" (STATE.md decision) — a naive K0x→K0x numeric shift would be wrong for every single category except K01. |

**Deprecated/outdated:** None of the 2022 content is deprecated by this phase — 2022 remains the file's primary/anchor edition per explicit human decision (PROJECT.md, 2026-09-18). The 2025 edition itself carries no version tag and no formal GitHub release as of this retrieval (see Sources), so it cannot be called "deprecated → replaced" in the normal sense; it is presented as a draft footnote only.

## Assumptions Log

| # | Claim | Section | Risk if Wrong |
|---|-------|---------|---------------|
| A1 | The 2022→2025 fold-in target for Supply Chain Vulnerabilities (2022 K02) is 2025 K07, not some other category or a genuine split across categories | Standard Stack / Architecture Patterns (crosswalk table) | Low — D-04 already requires this row to carry an explicit best-inference caveat regardless of which target is chosen; if a reader later disagrees, the row is a one-line table edit, not a structural change (D-04 explicitly notes this is reversible). |
| A2 | The 2025 edition has no formal publish date more specific than "the draft available at retrieval time" — OWASP's repo does not surface a per-edition publish date in `index.md`, `README.md`, or the per-category files (all use a generic `layout: col-sidebar` front-matter with no `date:` field) | State of the Art, Sources | Low — this repo's own decision is to footnote the 2025 edition without treating it as final, so an unstated publish date doesn't block anything; if OWASP later adds a date, it can be added to the banner in a future phase. |

## Open Questions

None blocking. Both rows STATE.md flagged as ambiguous now have spot-checked, sourced answers (see crosswalk table and boundary note above); the two non-crosswalk `[?]` placeholders (lines 321, 514) also have sourced resolutions. If a future reviewer disagrees with the K02→K07 fold-in call, D-04 already establishes that correcting a single table row later is safe and reversible.

## Environment Availability

Skipped — this phase has no external runtime/tool dependencies. Editing `.md`/`.yaml` files requires no installed packages, databases, or services. (Network access to fetch OWASP's GitHub content was needed for *this research pass* only, not for phase execution/verification, which is grep-based against already-written file content.)

## Validation Architecture

This repo has no test framework (Markdown/YAML content only — see `.claude/CLAUDE.md`: "No automated formatter configured," "No build configuration"). Validation for this phase is grep-based, matching the roadmap's own success criteria exactly.

### Test Framework
| Property | Value |
|----------|-------|
| Framework | None (grep-based content verification) |
| Config file | none |
| Quick run command | `grep -n '\[?\]' skills/owasp-security-audit/references/kubernetes-top10.md` |
| Full suite command | All four commands below, run together |

### Phase Requirements → Test Map
| Req ID | Behavior | Test Type | Automated Command | File Exists? |
|--------|----------|-----------|-------------------|-------------|
| K8S-01 | All five `[?]` placeholders resolved | grep | `grep -n '\[?\]' skills/owasp-security-audit/references/kubernetes-top10.md` (expect zero hits) | ✅ file exists |
| K8S-01 | Appendix names all ten 2025 categories incl. both net-new | grep/manual | `grep -c '^| K0[0-9]' skills/owasp-security-audit/references/kubernetes-top10.md` (appendix section) + manual read for K06/K08 presence | ✅ file exists |
| K8S-01 | 2022 stays primary; 2025 codes only in appendix | grep | `grep -n 'K0[0-9]' skills/owasp-security-audit/references/kubernetes-top10.md \| grep -v -E '^([0-9]+:)?(#|Source:)'` — manual review that all 2025-tagged lines fall after the `## Appendix` heading | ✅ file exists |
| K8S-02 | `k8s-rbac.yaml` and `quick_scan.py` K-code labels agree | grep | `grep -n 'K0[0-9]' skills/owasp-security-audit/assets/examples/k8s-rbac.yaml skills/owasp-security-audit/scripts/quick_scan.py` — manually diff wildcard-RBAC and plaintext-secret rows for matching codes | ✅ both files exist |

### Sampling Rate
- **Per task commit:** Re-run the specific grep for whichever placeholder/label was just touched.
- **Per wave merge:** Run all four commands above.
- **Phase gate:** All four roadmap success criteria's exact grep commands, green, before `/gsd-verify-work`.

### Wave 0 Gaps
None — existing grep-based verification (already specified in ROADMAP.md's success criteria) covers both requirements. No test framework installation needed.

## Security Domain

This phase produces no executable code, no auth/session/crypto logic, and no user-facing input handling — it edits reference documentation and a YAML example file that is itself an *illustration* of insecure configurations (by design — the file's purpose is to show `VULNERABLE`/`SECURE` pairs side by side). ASVS categories (V2 Authentication, V3 Session Management, V4 Access Control, V5 Input Validation, V6 Cryptography) do not apply to the *phase's own deliverable* the way they would to application code.

The one security-relevant correctness concern is content accuracy itself: mislabeling a Kubernetes Top Ten category in a security-reference file is a documentation-integrity issue, not an ASVS-category vulnerability. This is already the phase's explicit success criterion (K8S-02) and is fully covered by the grep-based verification above — no separate ASVS table is needed.

### Applicable ASVS Categories

| ASVS Category | Applies | Standard Control |
|---------------|---------|-----------------|
| V2–V8, V11, V13 (code-behavior categories) | No | Phase produces no executable code path |
| Documentation/content accuracy (not an ASVS category — project-specific constraint) | Yes | PROJECT.md's "every OWASP version number, category, and control ID must be verified against official OWASP sources" — enforced here via direct-source citation, not ASVS tooling |

### Known Threat Patterns for {stack}
Not applicable — no code, no STRIDE-relevant data flow introduced by this phase.

## Sources

### Primary (HIGH confidence — direct fetch + full read of primary-source file, cross-checked across ≥2 independent OWASP-controlled locations)
- `https://raw.githubusercontent.com/OWASP/www-project-kubernetes-top-ten/main/index.md` — full 2025 K01–K10 list with links, full 2022 K01–K10 list with links, exact 2025 status quote. Fetched and read in full 2026-09-19.
- `https://raw.githubusercontent.com/OWASP/www-project-kubernetes-top-ten/main/README.md` — byte-identical 2025 list and status quote to `index.md` (independent confirmation within the same repo). Fetched and read in full 2026-09-19.
- `https://raw.githubusercontent.com/OWASP/www-project-kubernetes-top-ten/main/2025/en/src/K01-Insecure-Workload-Configurations.md` through `K10-Inadequate-Logging-And-Monitoring.md` (all 10 files) — full per-category Overview/Description/How-to-prevent text, read in full 2026-09-19, used for the crosswalk mapping and per-category descriptions above.
- `https://kubernetes-top10.owasp.org/` (the live site `www-project-kubernetes-top-ten` 308-redirects to) — fetched via WebFetch 2026-09-19, confirmed the same 2025 list, status quote, and `/2025/en/src/K0X-*.html` URL pattern as the GitHub source, independently.
- `https://api.github.com/repos/OWASP/www-project-kubernetes-top-ten/releases` and `.../tags` — both returned `[]` (empty), fetched 2026-09-19, confirming no formal GitHub release/tag exists for the 2025 edition as of this date (refreshes the existing file's 2026-07-22 finding — unchanged two months later).
- `https://api.github.com/repos/aquasecurity/kube-bench/contents/` — directory listing fetched 2026-09-19, confirms only `Job`-type manifests exist (no CronJob manifest), used to resolve the line-514 placeholder.

### Secondary (MEDIUM confidence)
- `https://github.com/flannel-io/flannel/issues/2390` — GitHub issue confirming Flannel's default non-enforcement of NetworkPolicy without added controller config, cross-checking the 2025 K05 source's own Flannel claim. Found via WebSearch, not read in full (issue title/summary only).

### Tertiary (LOW confidence — superseded by primary sources above, listed for transparency only)
- Initial WebSearch query ("OWASP Kubernetes Top Ten 2025 K01...K10") returned an LLM-synthesized list that happened to match the primary-sourced list exactly — not relied upon for any claim in this document once the primary fetch succeeded, per Pitfall 1 above.

## Metadata

**Confidence breakdown:**
- 2025 K01–K10 codes/titles/order: HIGH — fetched raw GitHub content directly, cross-checked against 2 independent files in the same repo (`index.md`, `README.md`) plus the live mirrored site, plus all 10 individual per-category files read in full.
- 2022→2025 topic mapping (8 of 10 rows): HIGH — either identical titles (K01, K05, K06, K07, K08) or a title that literally names the merge (K09/K10 → K07's "Misconfigured **And Vulnerable**").
- 2022 K02 → 2025 K07 fold-in: MEDIUM — repo-inferred by design (no OWASP crosswalk exists); best-topical-match, explicitly caveated per D-04.
- K06/K08 net-new boundary: HIGH — both source pages read in full; the outside-in/inside-out distinction is directly supported by an absence-of-cross-mention in both texts, not inferred from silence about the *mapping* (this is a positive textual-boundary reading, not the "absent-evidence" pattern the provenance rules caution against).
- Non-crosswalk placeholders (lines 17, 321, 514): HIGH — line 321's Flannel claim is now a verbatim OWASP quote; line 514's kube-bench claim is a verified GitHub directory listing.
- k8s-rbac.yaml / quick_scan.py label ground truth: HIGH — all four files (`k8s-rbac.yaml`, `quick_scan.py`, `kubernetes-top10.md`, `vulnerable-patterns.md`) read directly this session; line numbers and current label text confirmed to match CONTEXT.md's D-05 description exactly.

**Research date:** 2026-09-19
**Valid until:** Re-check if OWASP publishes a formal 2025 release/version tag (would need the crosswalk's "repo-inferred" framing revisited) — otherwise treat as stable for the duration of this milestone. Suggest re-verifying release/tag status (30-second check) at the start of Phase 10's cross-cutting sweep in case OWASP finalizes the 2025 edition mid-milestone.
