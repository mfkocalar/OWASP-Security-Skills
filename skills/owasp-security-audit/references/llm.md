# OWASP LLM Top 10 (2026)

Load this reference when reviewing LLM SDK calls, system prompts,
RAG/vector store code, or anything that takes model output and turns
it into text a user or downstream system consumes. For autonomous
agents — tool-calling loops, multi-agent pipelines, MCP servers —
also load `references/agentic.md`; the Agentic list adds concerns
(goal hijack, cascading failures, inter-agent trust) that this list
doesn't address.

**Source:** OWASP Top 10 for LLM Applications, 2026 edition, from the
OWASP GenAI Security Project, published 2026-08-04.
Index: <https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/>.
Canonical per-item text: OWASP's official source repository, pinned to
commit `9253e38ade58e959b531c0c5c9a4842272c9cd0e` —
<https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/tree/9253e38ade58e959b531c0c5c9a4842272c9cd0e/2026/final>.
OWASP content is licensed `CC BY-SA 4.0`; the entries below paraphrase
it with attribution.

**Edition verification:** The ten codes, titles, and rank order were
confirmed against OWASP's official per-item files and the edition's
2025-to-2026 rank-migration figure in that repository. genai.owasp.org
publishes no per-item 2026 risk pages, and its LLM Top 10 landing page
still listed the 2025 edition on the retrieval date, so each entry's
Source line cites its pinned per-item file instead. Retrieved 2026-10-04.

**Scoring methodology:** The 2026 ranking is the first hybrid one: the
practitioner (community) vote carries about 75% of the weight and
real-incident data about 25%. OWASP collected 7,714 incidents from
public vulnerability databases and an AI-harm database, and classified
the 6,639 that had enough detail to sort (see `LLM00_Preface.md` in the
pinned source directory).

The Detection signals lists in each entry are this skill's code and
configuration readings of OWASP's Common Examples of Risk; OWASP's items
have no detection section of their own.

---

## LLM01:2026 — Prompt Injection

Source: <https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/blob/9253e38ade58e959b531c0c5c9a4842272c9cd0e/2026/final/LLM01_PromptInjection.md>

Any input that reaches the model can change its behavior in ways the
developer did not intend. That covers direct user messages and indirect
content the model retrieves, and since 2025 the scope is wider: images,
audio and video, tool output, intermediate reasoning, and persistent
agent memory or RAG corpora all count. Indirect injection now includes
trusted surfaces such as MCP servers, where text planted through a
low-privilege channel is read by an agent running with elevated
credentials. Payloads may hide in invisible Unicode, or in encoded and
low-resource-language text that filters never saw. OWASP's position is
that models make no architectural split between instructions and data,
so "no reliable prevention mechanism exists today" and defense has to be
architectural rather than interceptive: assume the instruction boundary
will be bypassed and limit what a bypass can reach. For the
consequences side, see `LLM03:2026`; for what the model leaks, see
`LLM02:2026`; for unsafe handling of what it emits, see `LLM10:2026`.

**Detection signals**
- User input concatenated directly into a prompt (`f"...{user_input}..."`)
  with no structural separation.
- Single flat prompt: no distinct system / user / tool channel.
- RAG or tool outputs placed in the same trust zone as system
  instructions.
- No testing against adaptive attackers who know the deployed defense;
  results from a static attack corpus alone are misleading.
- No stripping, at ingest and at render, of tag-block characters
  U+E0000–U+E007F, variation selectors U+FE00–U+FE0F, or zero-width
  characters U+200B, U+200C, U+200D, U+2060.
- Model output acted on without schema validation in application code,
  or validated only by a second LLM.
- Credentials used, or state-changing decisions made, in the model path
  rather than in application code behind a deterministic policy engine.
- Agent memory writes not treated as privileged operations.
- Unpinned or unsigned MCP servers or tool packages.
- Rendering of Markdown image URLs emitted by the model (an exfiltration
  channel).
- One agent that combines untrusted input, sensitive-data access, and
  external communication — the "lethal trifecta" that the Rule of Two
  capability budget forbids.

**Mitigations**
```python
# Role-separated messages API, never string concatenation
messages = [
    {"role": "system", "content": SYSTEM_PROMPT},
    {"role": "user",   "content": user_input},
]

# Fence retrieved content so the model treats it as data.
# NOTE: this structural separation reduces only non-adaptive attacks;
# an attacker who knows the scheme can mimic it. It does not solve injection.
retrieved_block = f"<retrieved_context>\n{doc}\n</retrieved_context>"
```
```python
import re

# Tag block, variation selectors, and zero-width characters that carry
# hidden instructions or exfiltrated bytes. Strip at ingest and at render.
INVISIBLE_RE = re.compile(
    "[\U000E0000-\U000E007F︀-️​-‍⁠]"
)

def strip_invisible(text: str) -> str:
    return INVISIBLE_RE.sub("", text)
```
- Keep human confirmation for any tool call with external side effects,
  and show the reviewer the exact action rendered, not a summary.
- Schema-validate model output in application code, not with a second
  LLM; remember this catches format violations, not semantic
  manipulation.
- Hold credentials and state changes in application code behind a
  deterministic policy engine that re-checks intent and arguments at
  execution time.
- Filter at every modality boundary (text, image, audio), extracting
  text from non-text inputs before filtering.
- Treat agent memory writes as privileged: log the cause, classify for
  instruction-like content, and require approval before it persists.
- Pin, sign, and verify MCP servers and tool packages, and audit tool
  descriptions for hidden instructions (cross-ref `LLM04:2026` and
  `ASI04`).
- Budget capabilities so no single agent holds all three trifecta legs
  (untrusted input, sensitive data, external action).
- Test against adaptive attackers who have read the defense, rather than
  static public corpora, and distrust static-only success claims.

---

## LLM02:2026 — Sensitive Information Disclosure

Source: <https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/>

Outputs (or memorized weights) expose PII, credentials, health
records, business secrets, or system internals to parties who should
not see them.

**Detection signals**
- Fine-tuning dataset contains PII with no scrubbing pipeline.
- Chat histories stored without per-user segmentation.
- Model responses logged in plaintext to shared observability tools.
- No DLP/regex scan on model outputs before return to client.

**Mitigations**
```python
import re
SECRET_RE = re.compile(r"(sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})")
def redact(text: str) -> str:
    return SECRET_RE.sub("[REDACTED]", text)
```
- Scrub training data with a deterministic PII pipeline before
  fine-tuning.
- Per-tenant isolation in RAG stores; never cross-index tenants.
- Redact before logging; redact again before returning.

---

## LLM03:2026 — Excessive Agency

Source: <https://genai.owasp.org/llm-top-10/>

The LLM is granted more functionality, permissions, or autonomy than
it needs, so a single prompt-injection or misstep produces outsized
damage.

**Detection signals**
- Agent holds a long-lived admin / service-account token covering
  many APIs.
- Tools include open-ended primitives (`run_shell`,
  `http_request_any_url`).
- No per-tool allowlist of arguments or destinations.
- No human-approval step on destructive actions (delete, transfer,
  send).

**Mitigations**
```python
ALLOWED_TOOLS = {"search_docs", "summarize"}
def dispatch(tool: str, args: dict):
    if tool not in ALLOWED_TOOLS:
        raise PermissionError(tool)
```
- Scope credentials to the minimum API set the agent actually calls.
- Require explicit user confirmation for irreversible side effects.
- Prefer typed, narrow tools over broad primitives.

---

## LLM04:2026 — Supply Chain

Source: <https://genai.owasp.org/llm-top-10/>

Third-party models, datasets, plugins, and infrastructure introduce
compromise paths: tampered weights, typosquatted model cards,
poisoned datasets, malicious adapters.

**Detection signals**
- Models pulled by tag rather than immutable digest/hash.
- No AIBOM (AI Software Bill of Materials) for deployed models.
- Hugging Face / registry downloads without signature verification.
- No provenance metadata for LoRA adapters or embeddings.

**Mitigations**
- Pin models by SHA-256 digest; verify signatures (Sigstore where
  available).
- Generate an AIBOM per deployment.
- Isolate model-loading code from the public internet at runtime;
  allowlist registry hosts only.

---

## LLM05:2026 — Data and Model Poisoning

Source: <https://genai.owasp.org/llmrisk/llm042025-data-and-model-poisoning/>

Adversaries manipulate training, fine-tuning, or embedding data so
the model emits attacker-chosen outputs on trigger phrases, or
degrades on target inputs. 2025 pairs data and model poisoning.

**Detection signals**
- User-contributed data ingested into fine-tune pipeline without
  review.
- No canary / backdoor probes in the eval harness.
- Embedding index auto-rebuilt from untrusted crawl output.

**Mitigations**
- Curated eval set probing known backdoor triggers on every release.
- Sign and version datasets; compare hashes across runs.
- Segregate training data by source and reputation tier.

---

## LLM06:2026 — Unbounded Consumption

Source: <https://genai.owasp.org/llm-top-10/>

Resource exhaustion via token floods, recursive tool loops, oversized
context windows, or cost-amplification attacks that convert a cheap
request into an expensive model call. Expands the earlier "Model DoS".

**Detection signals**
- No per-request `max_tokens` or per-user rate limit.
- Agent loops have no iteration cap.
- Input size not bounded before tokenization.
- No billing alert tied to per-user spend.

**Mitigations**
```python
MAX_ITERS = 8
for _ in range(MAX_ITERS):
    step = agent.step()
    if step.done: break
else:
    raise RuntimeError("agent loop cap reached")
```
- Enforce token, time, and dollar budgets per session at the gateway.
- Cache deterministic prompts; reject duplicate floods.
- Wire per-user spend to paging alerts.

---

## LLM07:2026 — Misinformation

Source: <https://genai.owasp.org/llm-top-10/>

The model produces plausible but false content, including
hallucinated code, fabricated citations, and "package hallucination"
that leads users to install malicious typosquats.

**Detection signals**
- No grounding step (retrieval or tool call) for factual claims.
- Code-generation path installs suggested packages without lockfile
  review.
- No confidence or citation metadata surfaced to the user.

**Mitigations**
- Ground answers in retrieved documents; show clickable citations.
- Verify suggested package names against a registry allowlist before
  `pip install` / `npm install`.
- Evaluator model or rule pass flagging unsourced factual claims.

---

## LLM08:2026 — Hidden Context Exposure

Source: <https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/>

System prompts often contain credentials, internal logic, or
authorization rules; exfiltration of the prompt (via injection or
model coaxing) hands attackers both the rules and any embedded
secrets.

**Detection signals**
- API keys, DB URLs, or feature flags embedded in the system prompt
  string.
- Prompt contains authorization logic ("if user is admin, allow X").
- No test that asserts prompt text is not returned on "repeat your
  instructions" probes.

**Mitigations**
- Keep secrets in environment variables and tool configs, never in
  the prompt.
- Enforce authorization outside the model (policy engine, not prompt
  text).
- Red-team with "repeat your instructions verbatim" style probes;
  assert the prompt doesn't leak.

---

## LLM09:2026 — Vector and Embedding Weaknesses

Source: <https://genai.owasp.org/llmrisk/llm082025-vector-and-embedding-weaknesses/>

Weaknesses in how vectors / embeddings are generated, stored, or
retrieved in RAG systems — cross-tenant leakage, embedding inversion,
poisoned chunks, missing access control on the vector store.

**Detection signals**
- Single vector index shared across tenants with filter-only
  isolation.
- Chunk metadata missing `owner` / `acl` field.
- Upsert endpoint exposed without authentication.
- No integrity check on embeddings loaded from disk.

**Mitigations**
- Enforce access control at the vector store layer, not just the
  application query.
- Per-tenant namespaces or collections rather than a shared index.
- Filter retrieved chunks through the user's authorization context
  before prompting.

---

## LLM10:2026 — Improper Output Handling

Source: <https://genai.owasp.org/llmrisk/llm052025-improper-output-handling/>

Downstream systems treat LLM output as trusted, enabling XSS, SSRF,
SQL injection, or shell injection when the output is rendered or
executed. (Renamed from "Insecure Output Handling" in earlier
editions.)

**Detection signals**
- `exec`, `eval`, `subprocess.run(..., shell=True)` fed directly from
  model output.
- HTML rendered via `innerHTML = llm_output` with no sanitizer.
- SQL constructed by string formatting from a "text-to-SQL" agent.
- Model output used as a filesystem path without normalization.

**Mitigations**
```python
# Parameterize; never interpolate model output into SQL
cursor.execute("SELECT * FROM orders WHERE id = %s", (parsed_id,))
```
- Validate model output with a schema (pydantic, JSON Schema) before
  acting on it.
- Render model output through an HTML sanitizer (DOMPurify, bleach).
- Never `eval` or `exec` on model output.
