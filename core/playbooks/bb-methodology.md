# BB METHODOLOGY — Mindset + 5-Phase Flow

## MINDSET
Hunting is "prove an attack scenario", not "find a bug". Think like an attacker with a goal.

### Daily discipline
1. **Define**: today I target [feature] to achieve [C/I/A/ATO/RCE]
2. **Select**: 1–2 vuln classes only (no wandering)
3. **Execute**: focus only on selected techniques

### 4 thinking domains
- **Critical**: question every trust boundary. Frontend-disabled? Send raw via proxy. `user_role=user` cookie? Change to admin. `price=1000`? Change to 1.
- **Multi-perspective**: horizontal (A's token + B's ID = IDOR), vertical (user → /admin), data-flow (hidden JSON params), time/state (race conditions, post-delete session reuse), client (mobile UA → legacy weaker API), business ($-impact).
- **Tactical**: naming anomalies (`userId` vs sudden `user_id` = different dev = weaker), error-shape diff (different backend), env diff (prod vs dev), JS file diff (new endpoints), framework version CVEs.
- **Strategic**: asymmetry (defender patches all, you need ONE). Intuition log ("feels wrong" — verify later). JIT learning.

## 5-PHASE NON-LINEAR FLOW
Move freely between phases. Stuck → go back.

### Phase 0 — Session start
"Today I target X to achieve Y via vuln class Z." Wide (recon sweep) vs Deep (focused testing).

### Phase 1 — Recon
Subdomain enum → DNS → HTTP probe → port scan → tech detect. JS file analysis. Cloud resource discovery.

### Phase 2 — Mapping
Map all endpoints. Identify auth model. Find business-critical flows (payment, register, password reset, data export). Download/analyze JS for hidden routes/secrets. Note "weird" behaviors.

### Phase 3 — Discovery
Decision tree by input type:
- ID param → IDOR checklist
- Search/filter → SQLi/NoSQLi
- URL/webhook/PDF → SSRF
- Reflected text → XSS
- File upload → SVG XSS, web shell, traversal
- Price/coupon → business logic, race
- Login/2FA/reset → auth bypass
- Profile update → mass assignment
- Template editor → SSTI

Detection order: error-based (`'`, `"`, `{{7*7}}`) → time-based (`SLEEP(10)`) → OOB (interactsh/burp collab) → boolean (`AND 1=1` vs `1=0`).

### Phase 4 — Prove & escalate
Turn Low → Critical:
- XSS → cookie steal (session hijack/ATO). HttpOnly? → force email change via XHR.
- IDOR → automate scrape, prove scale. UUID? → find leak source.
- SSRF → DON'T REPORT DNS-only. Reach 169.254.169.254 → extract keys → RCE.
- SQLi → INTO OUTFILE → web shell → RCE.
- Open redirect → OAuth → token theft → ATO.

Check: 0–1 click? all-users or role-specific? $ impact?

### Phase 5 — Validate & report
Run 7-Question Gate. PASS → write report. FAIL → KILL. Borderline → /triage.

## ANTI-PATTERNS
- Program hopping (stick 2 weeks/30h minimum)
- Tool-only hunting (automation finds dups; manual finds unique)
- Rabbit hole (45 min max per param — set timer)
- No goal ("just looking around" = wasted time)
