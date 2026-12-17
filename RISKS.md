# Risk register
| Risk | Severity | Mitigation / gate |
|---|---|---|
| AI-only engineering oversight | Critical | small reviewable increments, reproducible tests, independent reviews before launch |
| Accounting errors | Critical | qualified accountant, approved posting matrix, reconciliations |
| Tenant exposure | Critical | scoped DB roles, adversarial isolation tests |
| Online-only Syria connectivity | Critical | field pilot, safe retry, clear status, continuity procedure; no offline v1 |
| Central outage | Critical | redundancy, backup, tested recovery |
| Privileged compromise | Critical | MFA, isolated admin API, protected audit |
| Migration failure | High | staged compatible migrations, recovery drill |
| Hardware/Arabic printing | High | physical test matrix before Windows selection |
| Regulatory/provider eligibility | Critical | current legal/provider review before contracting or launch |
| Unprofitable billing | High | cost model and contractual billing rules before activation |
| Scope/maintenance | High | modular boundaries, phased release, no unnecessary distributed systems |
| Context loss | High | versioned source, status, decisions and test evidence |
| Foundation not runtime verified | High | SDK/Docker and network unavailable here; run CI or local stack before adding dependent functionality |
| Local development exposure | High | loopback only, generated credentials, no customer data; production startup disabled |
| Dependency drift | High | restore/scan, generate lockfiles and pin image/action digests before release |
