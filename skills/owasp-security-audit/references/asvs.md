# OWASP ASVS — Application Security Verification Standard

Load this reference when a user asks a compliance-shaped question:
"does this meet ASVS L2?", "which requirements apply to session
management?", "what's the bar for a regulated environment?" ASVS is
a **verification** standard — a list of testable requirements, not
a narrative standard like the Top 10.

**Source:** OWASP Application Security Verification Standard (ASVS) 5.0.0 —
<https://owasp.org/www-project-application-security-verification-standard/>.
Requirement text, chapter files and version mappings come from OWASP's own
repository, <https://github.com/OWASP/ASVS>, pinned to commit
`2b300716ebbef654788d0a14d6c878cecc70c2e9`. OWASP content is licensed
`CC BY-SA 4.0`; the entries below paraphrase it with attribution.

**Edition verification:** ASVS 5.0.0, released 2025-05-30, is the latest stable
edition: the project page names it as the current version, and the repository
has no release tag for any later edition. Chapter names, requirement IDs and
levels were read from the pinned CSV
`5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv`
and the chapter files. Every ID cited below is a key of the official mapping
file `5.0/mappings/mapping_v5.0.0_to_v4.0.3.yml` at that commit (sha256
`d92aafd2410526f6e62666cbb12bb4ae170c54de5021fd48bf0f481af955207f`). OWASP
corrected that file after the release tag (the `v5.0.0-6.2.10` row), so the
commit is pinned rather than the tag. Retrieved 2026-10-04.

**How to cite:** OWASP's versioned identifier format is
`v<version>-<chapter>.<section>.<requirement>`, for example `v5.0.0-6.2.1`.
Every ID in this file uses that form, because the same bare number names
different requirements in different editions. The final section of this file
explains how to translate reports that cite older numbers.

## Verification levels

ASVS defines three cumulative levels: each level includes every requirement of
the levels below it. The official CSV holds 345 requirements: 70 at L1, 183 at
L2 and 92 at L3.

- **L1** — the first layer and the starting point, about a fifth of the
  standard. These are the basic, first-line defenses against common attacks
  that need no other flaw to succeed.
- **L2** — where most applications should aim. L1 plus L2 together make up
  about 70% of the standard.
- **L3** — the remaining defense-in-depth and harder-to-implement controls.

Each requirement carries exactly one level: the lowest level at which it
applies. Which level to target is the organization's decision, made from its
own risk and maturity, not a tier fixed by the kind of data an application
holds. Some requirements tighten inside their own text at a higher level while
staying filed at their CSV level, for example `v5.0.0-6.3.3` (a
hardware-based factor at L3), `v5.0.0-12.1.2` and `v5.0.0-16.3.2`.

When the user asks "does this meet Ln", the answer is "for each
applicable chapter, here's the L1/L2/L3 requirements and which are
met / partially met / missing". Don't treat "pass" or "fail" as a
single number.

## The 17 chapters at a glance

| Chapter | Name | Requirements | L1 / L2 / L3 | Start here when the code has |
|---|---|---|---|---|
| V1 | Encoding and Sanitization | 30 | 8 / 19 / 3 | HTML, URL, JavaScript, SQL, OS-command or LDAP sinks, templates, XML or object deserialization |
| V2 | Validation and Business Logic | 13 | 4 / 7 / 2 | input validation, multi-step workflows, business limits, bulk or automated calls |
| V3 | Web Frontend Security | 31 | 8 / 11 / 12 | browser-facing pages, cookies, CSP and security headers, cross-origin messaging, third-party scripts |
| V4 | API and Web Service | 16 | 2 / 8 / 6 | REST, GraphQL or SOAP endpoints, WebSocket handlers, raw HTTP message handling |
| V5 | File Handling | 13 | 4 / 5 / 4 | file uploads, downloads, stored user files, archive extraction |
| V6 | Authentication | 47 | 13 / 22 / 12 | login, registration, password reset, MFA, identity provider integration |
| V7 | Session Management | 19 | 6 / 12 / 1 | session cookies or tokens, logout, timeouts, re-authentication |
| V8 | Authorization | 13 | 4 / 3 / 6 | role checks, object IDs in requests, multi-tenant data, admin functions |
| V9 | Self-contained Tokens | 7 | 4 / 3 / 0 | JWTs or similar signed tokens being issued or verified |
| V10 | OAuth and OIDC | 36 | 5 / 24 / 7 | OAuth clients, resource servers, authorization servers, OIDC logins |
| V11 | Cryptography | 24 | 3 / 11 / 10 | encryption, hashing, random values, key handling, signatures |
| V12 | Secure Communication | 12 | 3 / 6 / 3 | TLS settings, outbound HTTPS calls, service-to-service traffic |
| V13 | Configuration | 21 | 1 / 12 / 8 | config files, secrets, backend credentials, debug or build artifacts left exposed |
| V14 | Data Protection | 13 | 2 / 7 / 4 | personal or sensitive data, caching, client-side storage, data classification |
| V15 | Secure Coding and Architecture | 21 | 3 / 10 / 8 | third-party dependencies, race conditions, defensive coding patterns |
| V16 | Security Logging and Error Handling | 17 | 0 / 16 / 1 | logging calls, audit trails, error handlers, stack traces |
| V17 | WebRTC | 12 | 0 / 7 / 5 | WebRTC media, TURN servers, signaling |

V16 and V17 have no L1 requirements, so an L1-only review never covers
logging, and V13 has exactly one (`v5.0.0-13.4.1`).

## Mapping to code review

ASVS isn't a replacement for the Top 10 — the Top 10 tells you what
classes of bugs exist; ASVS tells you what controls a verified app
must have in place. Use the Top 10 for offense ("what can go wrong
here?") and ASVS for defense ("what must be true for this to be
secure?").

When a user pastes an auth flow and asks for an ASVS check, walk
through the chapter's requirements and say which are satisfied, which
are violated, and which can't be determined from the snippet.

---

## V1: Encoding and Sanitization

Covers how untrusted data is encoded, escaped and sanitized before it reaches
an interpreter, plus memory-unsafe code and safe handling of serialized data.

Source: <https://github.com/OWASP/ASVS/blob/2b300716ebbef654788d0a14d6c878cecc70c2e9/5.0/en/0x10-V1-Encoding-and-Sanitization.md>

Sections: 1.1 Encoding and Sanitization Architecture; 1.2 Injection Prevention; 1.3 Sanitization; 1.4 Memory, String, and Unmanaged Code; 1.5 Safe Deserialization

---

## V2: Validation and Business Logic

Covers documented validation rules, input validation at a trusted layer,
business-logic integrity and protection against automated abuse.

Source: <https://github.com/OWASP/ASVS/blob/2b300716ebbef654788d0a14d6c878cecc70c2e9/5.0/en/0x11-V2-Validation-and-Business-Logic.md>

Sections: 2.1 Validation and Business Logic Documentation; 2.2 Input Validation; 2.3 Business Logic Security; 2.4 Anti-automation

---

## V3: Web Frontend Security

Covers what the browser is told to do with a response: content interpretation,
cookie setup, security headers, origin separation and external resources.

Source: <https://github.com/OWASP/ASVS/blob/2b300716ebbef654788d0a14d6c878cecc70c2e9/5.0/en/0x12-V3-Web-Frontend-Security.md>

Sections: 3.1 Web Frontend Security Documentation; 3.2 Unintended Content Interpretation; 3.3 Cookie Setup; 3.4 Browser Security Mechanism Headers; 3.5 Browser Origin Separation; 3.6 External Resource Integrity; 3.7 Other Browser Security Considerations

---

## V4: API and Web Service

Covers generic web-service hardening, validation of HTTP message structure,
and the GraphQL and WebSocket protocols.

Source: <https://github.com/OWASP/ASVS/blob/2b300716ebbef654788d0a14d6c878cecc70c2e9/5.0/en/0x13-V4-API-and-Web-Service.md>

Sections: 4.1 Generic Web Service Security; 4.2 HTTP Message Structure Validation; 4.3 GraphQL; 4.4 WebSocket

---

## V5: File Handling

Covers documented file-handling rules, accepting and checking uploads, where
files are stored and how they are served back.

Source: <https://github.com/OWASP/ASVS/blob/2b300716ebbef654788d0a14d6c878cecc70c2e9/5.0/en/0x14-V5-File-Handling.md>

Sections: 5.1 File Handling Documentation; 5.2 File Upload and Content; 5.3 File Storage; 5.4 File Download

---

## V6: Authentication

Covers how users and services prove identity: password policy, general
authentication controls, credential lifecycle and recovery, multi-factor
mechanisms and delegation to an identity provider.

Source: <https://github.com/OWASP/ASVS/blob/2b300716ebbef654788d0a14d6c878cecc70c2e9/5.0/en/0x15-V6-Authentication.md>

Sections: 6.1 Authentication Documentation; 6.2 Password Security; 6.3 General Authentication Security; 6.4 Authentication Factor Lifecycle and Recovery; 6.5 General Multi-factor authentication requirements; 6.6 Out-of-Band authentication mechanisms; 6.7 Cryptographic authentication mechanism; 6.8 Authentication with an Identity Provider

**L1**
- `v5.0.0-6.1.1` Documentation check: the documentation explains how rate
  limiting, anti-automation and adaptive responses defend against credential
  stuffing and password brute force, how they are configured, and how they
  avoid letting an attacker lock legitimate users out.
- `v5.0.0-6.2.1` Passwords chosen by users are at least 8 characters long; 15
  or more is the strongly advised minimum.
- `v5.0.0-6.2.2` Users are able to change their own password.
- `v5.0.0-6.2.3` Changing a password requires both the current password and the
  new one.
- `v5.0.0-6.2.4` At registration and on every password change, the new password
  is screened against a list of at least the 3000 most common passwords that
  also satisfy the application's own policy (for example its minimum length).
- `v5.0.0-6.2.5` Passwords made of any characters are accepted; there are no
  composition rules demanding upper case, lower case, digits or symbols.
- `v5.0.0-6.2.6` Password fields are masked with `type=password`; letting the
  user briefly reveal the whole value or the last typed character is
  acceptable.
- `v5.0.0-6.2.7` Pasting, browser password helpers and external password
  managers all work on password fields.
- `v5.0.0-6.2.8` The password is checked exactly as the user typed it, with no
  truncation or case conversion.
- `v5.0.0-6.3.1` The defenses against credential stuffing and password brute
  force are actually implemented as the security documentation describes.
- `v5.0.0-6.3.2` Default accounts such as root, admin or sa do not exist, or
  are disabled.
- `v5.0.0-6.4.1` System-generated initial passwords or activation codes come
  from a secure random source, follow the password policy, expire after a short
  time or on first use, and never become the user's long-term password.
- `v5.0.0-6.4.2` There are no password hints and no knowledge-based "secret
  questions".

**L2**
- `v5.0.0-6.1.2` Documentation check: a list of context-specific words
  (permutations of organization, product, system, project, department or role
  names and the like) is documented so they can be blocked in passwords.
- `v5.0.0-6.1.3` Documentation check: when the application has several
  authentication pathways, all of them are documented together with the
  controls and authentication strength that must be enforced the same way on
  each.
- `v5.0.0-6.2.9` Passwords of at least 64 characters are accepted.
- `v5.0.0-6.2.10` A password stays valid until it is found compromised or the
  user changes it; the application never forces periodic rotation.
- `v5.0.0-6.2.11` The documented list of context-specific words is actually
  applied to reject easily guessed passwords.
- `v5.0.0-6.2.12` New passwords at registration and on change are checked
  against a set of known breached passwords.
- `v5.0.0-6.3.3` Access needs multi-factor authentication or a combination of
  single-factor mechanisms. At L3 one factor must be a hardware-based
  mechanism that resists phishing and impersonation and requires a deliberate
  user action (such as pressing a button on a FIDO key or phone). Weakening any
  part of this needs a fully documented rationale and compensating controls.
- `v5.0.0-6.3.4` When several authentication pathways exist, none is
  undocumented, and controls and authentication strength are enforced
  consistently across them.
- `v5.0.0-6.4.3` Forgotten-password recovery is secure and does not bypass any
  multi-factor mechanism that is enabled.
- `v5.0.0-6.4.4` When a user loses a multi-factor authentication factor,
  identity proofing at the same level as at enrollment is carried out.
- `v5.0.0-6.5.1` Lookup secrets, out-of-band requests or codes, and TOTPs can
  be used successfully only once.
- `v5.0.0-6.5.2` Backend storage of lookup secrets with fewer than 112 bits of
  entropy (about 19 random alphanumeric characters, or 34 random digits) uses
  an approved password-storage hashing algorithm that mixes in a 32-bit random
  salt; a plain standard hash suffices from 112 bits upward.
- `v5.0.0-6.5.3` Lookup secrets, out-of-band codes and TOTP seeds are generated
  with a CSPRNG so they cannot be predicted.
- `v5.0.0-6.5.4` Lookup secrets and out-of-band codes carry at least 20 bits of
  entropy; roughly 4 random alphanumeric characters or 6 random digits is
  normally enough.
- `v5.0.0-6.5.5` Out-of-band requests, codes, tokens and TOTPs have a defined
  lifetime: at most 10 minutes for out-of-band, at most 30 seconds for TOTP.
- `v5.0.0-6.6.1` Phone-network OTP delivery (call or SMS) is offered only for a
  previously validated number, alongside stronger options such as TOTP, with
  users told about its risks. At L3, phone and SMS must not be offered at all.
- `v5.0.0-6.6.2` Out-of-band requests, codes or tokens are bound to the
  authentication request that produced them and cannot be used for an earlier
  or later one.
- `v5.0.0-6.6.3` Code-based out-of-band mechanisms are rate limited against
  brute force; codes with at least 64 bits of entropy are worth considering.
- `v5.0.0-6.8.1` With several identity providers, one provider cannot be used
  to impersonate a user of another (for example through an identical user
  identifier); the usual mitigation keys accounts on the IdP identifier plus
  the user's ID at that IdP.
- `v5.0.0-6.8.2` Digital signatures on authentication assertions such as JWTs
  or SAML assertions are always checked for presence and validity, and unsigned
  or badly signed assertions are rejected.
- `v5.0.0-6.8.3` SAML assertions are processed uniquely and used only once
  within their validity period, preventing replay.
- `v5.0.0-6.8.4` When the application expects a specific authentication
  strength, method or recency from a separate identity provider, it verifies
  that from the information the provider returns (for OIDC, claims such as
  `acr`, `amr` and `auth_time`). If the provider supplies none, a documented
  fallback assumes the weakest mechanism, single-factor username and password.

**L3**
- `v5.0.0-6.3.5` Users are told about suspicious authentication attempts,
  whether they succeeded or not: an unusual location or client, partial success
  with only one of several factors, a login after long inactivity, or a success
  after repeated failures.
- `v5.0.0-6.3.6` Email is not used as a single-factor or multi-factor
  authentication mechanism.
- `v5.0.0-6.3.7` Users are notified when their authentication details change,
  such as a credential reset or a change of username or email address.
- `v5.0.0-6.3.8` Valid users cannot be inferred from failed authentication
  challenges through error messages, HTTP status codes or response timing;
  registration and forgotten-password flows share this protection.
- `v5.0.0-6.4.5` Where an authentication mechanism expires, renewal
  instructions go out early enough to finish before the old one lapses, with
  automated reminders if needed.
- `v5.0.0-6.4.6` Administrators can start a password reset for a user but
  cannot choose or set the password, so they never learn it.
- `v5.0.0-6.5.6` Any authentication factor, physical devices included, can be
  revoked after theft or other loss.
- `v5.0.0-6.5.7` Biometric authentication is used only as a secondary factor,
  together with something the user has or knows.
- `v5.0.0-6.5.8` TOTPs are validated against a time source from a trusted
  service, never one supplied by the client or otherwise untrusted.
- `v5.0.0-6.6.4` Where push notifications are used for multi-factor
  authentication, rate limiting prevents push bombing; number matching can also
  help.
- `v5.0.0-6.7.1` Certificates used to verify cryptographic authentication
  assertions are stored so that they are protected from modification.
- `v5.0.0-6.7.2` The challenge nonce is at least 64 bits long and statistically
  unique, or at minimum unique for as long as the cryptographic device lives.

---

## V7: Session Management

Covers how sessions are created, bounded in time, terminated and defended
against abuse, including re-authentication in federated setups. Cookie
attributes live in V3 under Cookie Setup.

Source: <https://github.com/OWASP/ASVS/blob/2b300716ebbef654788d0a14d6c878cecc70c2e9/5.0/en/0x16-V7-Session-Management.md>

Sections: 7.1 Session Management Documentation; 7.2 Fundamental Session Management Security; 7.3 Session Timeout; 7.4 Session Termination; 7.5 Defenses Against Session Abuse; 7.6 Federated Re-authentication

---

## V8: Authorization

Covers documented authorization rules and their enforcement at function, data
and field level, plus tenant isolation and administrative interfaces.

Source: <https://github.com/OWASP/ASVS/blob/2b300716ebbef654788d0a14d6c878cecc70c2e9/5.0/en/0x17-V8-Authorization.md>

Sections: 8.1 Authorization Documentation; 8.2 General Authorization Design; 8.3 Operation Level Authorization; 8.4 Other Authorization Considerations

---

## V9: Self-contained Tokens

Covers whether a self-contained token (such as a JWT) comes from a trusted
source with its integrity checked, and what its content must satisfy.

Source: <https://github.com/OWASP/ASVS/blob/2b300716ebbef654788d0a14d6c878cecc70c2e9/5.0/en/0x18-V9-Self-contained-Tokens.md>

Sections: 9.1 Token source and integrity; 9.2 Token content

---

## V10: OAuth and OIDC

Covers every role in OAuth and OpenID Connect deployments: client, resource
server, authorization server, OIDC client, OpenID Provider and consent.

Source: <https://github.com/OWASP/ASVS/blob/2b300716ebbef654788d0a14d6c878cecc70c2e9/5.0/en/0x19-V10-OAuth-and-OIDC.md>

Sections: 10.1 Generic OAuth and OIDC Security; 10.2 OAuth Client; 10.3 OAuth Resource Server; 10.4 OAuth Authorization Server; 10.5 OIDC Client; 10.6 OpenID Provider; 10.7 Consent Management

The chapter has 36 requirements (5 L1 / 24 L2 / 7 L3). Its five L1
requirements, `v5.0.0-10.4.1` to `v5.0.0-10.4.5`, all apply to the OAuth
authorization server. Open the Source chapter when code implements an OAuth
client, resource server, authorization server, OIDC client or OpenID Provider.

---

## V11: Cryptography

Covers keeping an inventory of cryptography, choosing and implementing
algorithms safely, generating random values and protecting data in use.

Source: <https://github.com/OWASP/ASVS/blob/2b300716ebbef654788d0a14d6c878cecc70c2e9/5.0/en/0x20-V11-Cryptography.md>

Sections: 11.1 Cryptographic Inventory and Documentation; 11.2 Secure Cryptography Implementation; 11.3 Encryption Algorithms; 11.4 Hashing and Hash-based Functions; 11.5 Random Values; 11.6 Public Key Cryptography; 11.7 In-Use Data Cryptography

---

## V12: Secure Communication

Covers TLS configuration, HTTPS toward external-facing services and the
security of traffic between internal services.

Source: <https://github.com/OWASP/ASVS/blob/2b300716ebbef654788d0a14d6c878cecc70c2e9/5.0/en/0x21-V12-Secure-Communication.md>

Sections: 12.1 General TLS Security Guidance; 12.2 HTTPS Communication with External Facing Services; 12.3 General Service to Service Communication Security

---

## V13: Configuration

Covers documented configuration, secure backend communication settings, secret
management and avoiding unintended information leakage.

Source: <https://github.com/OWASP/ASVS/blob/2b300716ebbef654788d0a14d6c878cecc70c2e9/5.0/en/0x22-V13-Configuration.md>

Sections: 13.1 Configuration Documentation; 13.2 Backend Communication Configuration; 13.3 Secret Management; 13.4 Unintended Information Leakage

---

## V14: Data Protection

Covers classifying data, protecting it on the server and limiting what the
client stores or caches.

Source: <https://github.com/OWASP/ASVS/blob/2b300716ebbef654788d0a14d6c878cecc70c2e9/5.0/en/0x23-V14-Data-Protection.md>

Sections: 14.1 Data Protection Documentation; 14.2 General Data Protection; 14.3 Client-side Data Protection

---

## V15: Secure Coding and Architecture

Covers documented secure-coding and architecture decisions, dependency and
component hygiene, defensive coding and safe concurrency.

Source: <https://github.com/OWASP/ASVS/blob/2b300716ebbef654788d0a14d6c878cecc70c2e9/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md>

Sections: 15.1 Secure Coding and Architecture Documentation; 15.2 Security Architecture and Dependencies; 15.3 Defensive Coding; 15.4 Safe Concurrency

---

## V16: Security Logging and Error Handling

Covers documented logging rules, what gets logged and which security events
matter, protecting the logs, and handling errors without leaking details.

Source: <https://github.com/OWASP/ASVS/blob/2b300716ebbef654788d0a14d6c878cecc70c2e9/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md>

Sections: 16.1 Security Logging Documentation; 16.2 General Logging; 16.3 Security Events; 16.4 Log Protection; 16.5 Error Handling

---

## V17: WebRTC

Covers the three places WebRTC deployments need attention: TURN servers, media
handling and signaling.

Source: <https://github.com/OWASP/ASVS/blob/2b300716ebbef654788d0a14d6c878cecc70c2e9/5.0/en/0x26-V17-WebRTC.md>

Sections: 17.1 TURN Server; 17.2 Media; 17.3 Signaling

The chapter has 12 requirements, none at L1 (7 L2 / 5 L3). Open the Source
chapter for code that runs TURN servers, handles media or implements signaling.

---

## Using this chapter-by-chapter

When reviewing against ASVS:

1. Identify which chapters apply by what the code does. A login flow touches V6
   (Authentication) and V7 (Session Management), plus V3 (Web Frontend
   Security) for cookie attributes and V16 (Security Logging and Error
   Handling) for security events. A data-export endpoint touches V8
   (Authorization), V14 (Data Protection) and V16, plus V4 (API and Web
   Service) when it is served as an API. The last column of the chapter table
   covers the rest.
2. Within each chapter, check the documentation requirements (always its first
   section) separately from the implementation requirements. Documentation that
   is not visible in the snippet is "cannot be determined", not "missing".
3. Walk the L1 requirements first, then L2 and L3 up to the level the user or
   organization targets. Remember that V16 has no L1 requirements.
4. In the report, cite the chapter, the level, the versioned ID, the verdict
   and the evidence: "V7 L3 — `v5.0.0-7.5.3` (further authentication before
   highly sensitive operations) — not met; `/admin/users/delete` completes on
   the session cookie alone."

The official ASVS CSV at the pinned commit is the canonical list for a
compliance deliverable. This reference paraphrases it and is not a substitute
for the official requirement text. Never state that an application is
ASVS-compliant on the strength of this file alone.

---

## Translating 4.0.3 IDs

A report or ticket that cites older ASVS IDs cannot be read against this file
by number, because 5.0.0 renumbered every chapter and requirement. The same
bare number points at unrelated requirements: `v4.0.3-2.1.1` required
user-set passwords of at least 12 characters, while `v5.0.0-2.1.1` requires
documented input-validation rules.

Translate through OWASP's official mapping files at the pinned commit:

- old to new:
  <https://raw.githubusercontent.com/OWASP/ASVS/2b300716ebbef654788d0a14d6c878cecc70c2e9/5.0/mappings/mapping_v4.0.3_to_v5.0.0.yml>
- new to old:
  <https://raw.githubusercontent.com/OWASP/ASVS/2b300716ebbef654788d0a14d6c878cecc70c2e9/5.0/mappings/mapping_v5.0.0_to_v4.0.3.yml>

Entries are tagged with keywords such as MOVED, SPLIT, MERGED, ADDED and
DELETED (a deletion carries a reason). Worked example: `v4.0.3-3.2.1` was
MOVED and became `v5.0.0-7.2.4` (a new session token on authentication). A
DELETED entry has no 5.0.0 equivalent; never substitute the nearest-looking
requirement.

Structural notes:

- The previous edition's architecture and threat-modeling chapter was removed,
  and its surviving requirements were spread across several chapters.
- Its malicious-code chapter has no 5.0.0 counterpart. Its one surviving
  requirement, `v4.0.3-10.3.2`, is now `v5.0.0-15.2.4`.
- V3, V9, V10, V15 and V17 are new chapters. V10 and V17 hold wholly new
  content; V3 and V9 gather material that used to sit in other chapters (the
  token material was part of session management); V15 groups general practices
  that fitted no existing chapter.
- Old chapters are referred to by name only here, because every V-number in
  this file means a 5.0.0 chapter.
