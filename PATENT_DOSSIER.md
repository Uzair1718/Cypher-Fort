# Confidential invention and prior-art screening supplement
30 December 2026. Internal working record, not a patent specification ready for legal filing, not a legal opinion, and not a declaration of inventorship. Do not publish or send before review and explicit permission.

## Candidate disclosure
Working title: State-continuous confidentiality verification across versioned software interfaces.
Technical problem: a user's cumulative observations may span multiple releases and interfaces, permitting unwanted inference even when earlier versions protected specific disclosures.
Research method: define a stable confidential abstract asset; model approved interfaces as finite observation functions; keep shared canonical exposure state; verify an old-to-new semantic identity mapping; independently check every observable candidate's partition; commit an authenticated ledger transition before releasing permitted output. A local two-phase anchor simulator detects ledger-only rollback and handles exact pending states after interruptions. The minimum ambiguity floor holds only under a fixed finite, deterministic observation model and trusted storage/mediation. The implementation does not prove generic compiled-code secrecy, constant time, absolute anti-reverse engineering or resistance to all AI.
Experimental evidence: 256-possible-secret finite-domain study, 31 passing regression/defensive tests, 104 abstract state exploration cases, 169 transitions. Evidence establishes functionality under defined assumptions, not novelty, nonobviousness or commercial performance.
Human inventorship: collect dated evidence of each person's actual inventive contribution (concept, derivation, technical choices, review), and have qualified counsel assess who can properly be listed. Do not submit an inventorship declaration based on AI-generated content alone.

## Fresh overlap on state continuity
- Memoir: Practical State Continuity for Protected Modules (2011). It studies trusted state, stale snapshots, safe recovery and explicitly discusses privacy-budget rollback. This is strong prior art against any broad claim to rollback protection for disclosure enforcement.
- Treaty: Secure Distributed Transactions (2022). Trusted freshness counters and two-phase commitment are established techniques.
- US9626119B2: counters, protected storage and failure recovery. Relevant to preparation/commit continuity; don't claim general two-phase secure storage.
- WO2024191341A1: application rollback prevention using monotonic progress. Relevant to generic application anti-rollback.
- Earlier Mardziel et al. knowledge enforcement (2011), Hicks et al. dynamic information flow (2005), and Askarov & Chong dynamic knowledge policies (2012) substantially overlap the core confidentiality concepts.

Claim scope screening:
| Element | Assessment |
|---|---|
| Finite ambiguity floor and query rejection | Existing knowledge-based enforcement |
| Cumulative state across observations | Existing auditing and privacy composition |
| Verified cross-version representation map | Related secure updating and policy research; exact narrower mechanism needs further search |
| Two-phase durable freshness and recovery | Strong existing prior art; engineering hardening, not new contribution by itself |
| Cross-interface migration with a specific semantic identity certificate | Narrow research question; neither novelty nor inventive step established |
| AI advisory layer with independent enforcement | Known architectural pattern; not a novel claim by itself |

Recommendation: no filing until there is a specific actual technical improvement over the strongest prior art, with experimental comparison and professional claim analysis. Search families/claims, accredit dates/status, translations, non-patent literature, citations and classification codes. A worldwide search is necessarily incomplete due to unpublished material; patentability, FTO and territorial enforceability are separate. No worldwide clearance exists in this dossier.

Sources:
- https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/memoir.pdf
- https://dse.in.tum.de/wp-content/uploads/2022/04/Treaty_PDFExpress.pdf
- https://patents.google.com/patent/US9626119B2/en
- https://patents.google.com/patent/WO2024191341A1/en
- https://www.cs.umd.edu/~mwh/papers/mardziel11belief.html
- https://www.cs.umd.edu/~mwh/papers/hicks05secupdate.html
- https://people.seas.harvard.edu/~chong/abstracts/AskarovC12.html
- https://www.wipo.int/en/web/patentscope

## Filing and assistance plan
IPO Pakistan's FAQ lists software among excluded subject matter and the application fees include PKR 6,750 standard filing. A professional must assess eligibility of the technical mechanism and local route before filing. User authorizes no spending. Worldwide protection is territorial; there is no universal world patent. WIPO lists Pakistan as a Paris Convention member but not a PCT contracting state; a solely Pakistani resident/national generally cannot directly use the PCT route on that basis alone. Ask counsel about Paris Convention national/regional filings and eligibility based on actual nationality/residence or qualified co-applicant, never invent a foreign applicant.
Free WIPO IAP professional assistance: Pakistan resident individual yearly income below PKR 2.5m (local) or 4m (international); registered Pakistan startup/SME yearly revenue below PKR 7m or 10m respectively. Eligibility also requires potentially patentable invention and patent-training demonstration or prior application evidence. Application requires true applicant details, ID/residency proof, income or turnover evidence and invention description. Counsel's free services do not eliminate government filing and other costs. Do not send documents before the user explicitly authorizes. A generic inquiry was previously sent to the official IAP address; patent application not submitted, no fee paid; no further email authorized.

Private applicant checklist (do not guess): applicant type, true inventor(s), actual legal ownership and assignments, residency/nationality, income/revenue eligibility, secure ID and proof, training completion, desired jurisdictions, confidentiality review, technical description/drawings, prior-art claims search, fee approval, and signature. User must confirm these before formal submission.
- https://ipo.gov.pk/patent
- https://ipo.gov.pk/patent_faqs
- https://www.wipo.int/en/web/inventor-assistance-program/w/iap-country-eligibility/pakistan
- https://www.wipo.int/en/web/inventor-assistance-program/beneficiaries
- https://www.wipo.int/en/web/inventor-assistance-program/inventors-apply
- https://www.wipo.int/en/web/pct-system/paris_non_pct
- https://www.wipo.int/en/web/patents/faq_patents

## v0.6 update — filing eligibility and technical disclosure (30 December 2026)
Counter-bound anchoring adds an independently maintained monotonic epoch to each authenticated state mutation, explicitly halting if the counter advances without a durable corresponding envelope. An optional TPM NV interface is implemented and tested by mock command semantics, not physical hardware. The TPM counter and authenticated freshness techniques are established prior art (TPM 2.0 specification, Memoir, Treaty); do not represent them as first-ever or claim broad hardware monotonicity. The existing version/semantic identity composition research remains an unproven candidate, not a patentability conclusion or freedom-to-operate opinion. A patent professional must screen claim-specific novelty, inventive step and local statutory eligibility; document actual human contribution, not AI-generated authorship assumptions.

Official filing recheck: IPO Pakistan lists PKR 6,750 for form P-1, with additional fees depending on filing details, and identifies computer software among exclusions. WIPO confirms Pakistan is a Paris Convention member but not a PCT contracting state. Patent rights are territorial. The WIPO Inventor Assistance Program may provide free professional assistance for qualifying Pakistani applicants, but does not cover government fees or other expenses. There is no universal free registration. No filing, payment, application submission, public disclosure or contact made.

Private application preparation (for qualified counsel; not completed official form): confirm applicant/entity, inventor(s) and actual inventive contributions, ownership/assignment, citizenship/residency and PCT eligibility, income/revenue and eligibility evidence, training requirement, specific technical problem/claimed solution, dated experiments and diagrams, relevant prior art and differentiating technical effect, target jurisdictions and commercialization plan. Do not invent these details, submit forms, or distribute confidential technical details without applicant verification and authority.
Sources: https://ipo.gov.pk/patent ; https://ipo.gov.pk/patent_faqs ; https://www.wipo.int/en/web/pct-system/paris_non_pct ; https://www.wipo.int/en/web/patents/faq_patents ; https://www.wipo.int/en/web/inventor-assistance-program ; https://www.wipo.int/en/web/inventor-assistance-program/w/iap-country-eligibility/pakistan
