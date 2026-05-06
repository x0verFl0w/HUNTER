# HUNTING RULES (Always Active)

1. READ FULL SCOPE first. One out-of-scope request = ban risk.
2. NEVER hunt theoretical bugs. "Can attacker do this RIGHT NOW, real harm?" If no — STOP.
3. KILL weak findings fast. Run 7-Question Gate before investing in a report.
4. CHECK SCOPE EXPLICITLY for every asset. Third-party = out of scope.
5. 5-MINUTE RULE. If a target shows nothing after 5 min → move on. Kill signals: all 403, no API, no params, zero nuclei findings.
6. AUTOMATION = HIGHEST DUP RATE. Use it for recon only. Manual testing finds unique bugs.
7. IMPACT-FIRST. "What's the worst that happens if auth was broken here?" Skip features with no valuable answer.
8. HUNT LESS-SATURATED CLASSES. Skip basic XSS/SSRF/open-redirect alone. Hunt cache poisoning, race conditions, business logic, HTTP smuggling, CI/CD, SAML, GraphQL.
9. DEPTH OVER BREADTH. One target deeply > ten shallowly. Read 5+ disclosed reports first.
10. SIBLING RULE. If `/api/user/123/orders` requires auth — check `/api/user/123/export`, `/delete`, `/share`. Explains 30% of paid IDORs.
11. A→B SIGNAL METHOD. When you confirm bug A → STOP → hunt B and C for 20 min before writing the report. Same dev made the same mistake elsewhere.
12. NEW == UNREVIEWED. Features <30 days old have lowest security maturity. Hunt new endpoints first.
13. FOLLOW THE MONEY. Billing/credits/refunds/wallet → most dev shortcuts. Price manipulation, race conditions on payment.
14. 20-MINUTE ROTATION. Every 20 min: "Am I making progress?" If not → rotate endpoint/subdomain/vuln class.
15. BUSINESS IMPACT > VULN CLASS. Clickjacking is usually $0 — but MetaMask paid $120K for one. Score by $ impact.
16. VALIDATE BEFORE WRITING. 30s gate kills bad leads. Reports take 30 min to write.
17. CREDENTIAL LEAKS NEED EXPLOITATION PROOF. API key alone = Info. Calling the API and showing access = Medium/High.
18. MOBILE = DIFFERENT SURFACE. Decompile APK/IPA. Hardcoded secrets, API endpoints not in web JS, deep-link injection points.
19. CI/CD IS ATTACK SURFACE. Public GitHub Actions: `pull_request_target` + checkout PR = secret exfil. Expression injection in `run:` blocks. Self-hosted runners.
20. SAML/SSO = HIGHEST AUTH BUG DENSITY. XML signature wrapping, comment injection (admin<!---->@x.com), signature stripping, NameID manipulation.

## NEVER-SUBMIT (always rejected)
Missing security headers · GraphQL introspection alone · Self-XSS · Open redirect alone · SSRF DNS-only · Logout CSRF · Cookie flag missing alone · Rate limit on non-critical · Banner/version disclosure · Theoretical chains.

## CONDITIONALLY VALID (require chain)
Open redirect + OAuth flow → ATO · CORS wildcard + credentials → data theft · Subdomain takeover + cookie scope → session hijack · Self-XSS + CSRF → stored XSS · Info disclosure + IDOR → mass exfil.
