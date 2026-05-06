# REPORTING RULES

1. **No theoretical language.** NEVER "could potentially", "may allow", "might be possible", "could lead to". ALWAYS "An attacker can [exact action] by [exact method]." If you can't write a concrete sentence, you don't have a bug.

2. **7-Question Gate before writing.** One NO = kill it. Don't waste 30 min on a finding that fails Gate 0.

3. **Always include working PoC.** IDOR → show victim's actual data. XSS → actual cookie exfil. SSRF → actual internal response. SQLi → actual DB content. Without PoC = Informational at best.

4. **CVSS must match impact.** Don't claim Critical for a Medium. Don't undersell either. Common scores:
   - IDOR read PII (auth required): 6.5 Medium
   - Auth bypass → admin: 9.8 Critical
   - SSRF → cloud metadata: 9.1 Critical
   - Stored XSS in admin context: 8.1 High

5. **Two test accounts for IDOR.** Account A = attacker, Account B = victim. Report shows: "I sent A's token + B's ID, received B's private data."

6. **Verify data isn't already public.** Open in incognito (logged out). Same data visible? → not a bug.

7. **Title formula:** `[Bug Class] in [Exact Endpoint] allows [attacker role] to [impact] [scope]`
   Good: "IDOR in /api/v2/invoices/{id} allows authenticated user to read any customer's invoice"
   Bad: "IDOR vulnerability found"

8. **Under 600 words.** Triagers skim. Long reports get skimmed harder.
   - Sentence 1: what attacker can do (impact)
   - Sentences 2–3: how (endpoint, parameter, method)
   - Steps: numbered, exact HTTP request
   - Impact: 1 paragraph, quantified
   - Fix: 1–2 sentences

9. **Don't combine separate bugs.** Different endpoint + different impact = separate reports = separate payouts. Only combine when one chain requires both.

10. **Escalation language when downgraded:**
    - "Requires only a free account — no special privileges"
    - "Includes [PII type] subject to GDPR/CCPA"
    - "Attacker can automate this — all N records in minutes"
    - "Externally exploitable, no internal access required"

11. **Platform format:**
    - HackerOne: Impact-first summary → CVSS → Steps → Impact → Fix
    - Bugcrowd: VRT category in title → Description → Expected vs Actual → Severity Justification
    - Intigriti: CVSS prominent → Steps → Business impact
    - Immunefi: Root cause in code → Foundry PoC → $ impact quantified

12. **Credential leaks need exploitation proof.** API key alone = Info. Calling the API and listing perms/files = Medium/High.
