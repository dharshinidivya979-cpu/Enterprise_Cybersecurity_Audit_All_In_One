# Enterprise Cybersecurity & Database Audit Intelligence

**Database:** MySQL 8.0+  
**IDE:** MySQL Workbench  
**Project type:** Relational database / SQL security-audit project

## Business goal

Build a security event repository for authentication, authorization, privileged activity, incident investigation, and compliance evidence.

## Run the project

1. Install MySQL Server 8.0+ and open MySQL Workbench.
2. Connect to your local MySQL instance.
3. Select **File → Open SQL Script**.
4. Open `Enterprise_Cybersecurity_Audit_All_In_One.sql`.
5. Execute the script using the lightning-bolt button.
6. Refresh the **Schemas** panel and locate `enterprise_cybersecurity_audit`.
7. Expand **Tables** and **Views** to inspect the objects. Use **Select Rows - Limit 1000** to view table data.

## Included schema

1. `identities` — people, machine, and system identities
2. `service_accounts` — service ownership and credential rotation
3. `roles` — role catalogue and privilege risk
4. `permissions` — resource/action permission catalogue
5. `role_grants` — identity-to-role/permission grants and validity
6. `auth_events` — login, logout, MFA, and failed-login history
7. `privilege_requests` — privileged access request and approval workflow
8. `db_audit_events` — database activity and configuration audit trail
9. `alert_rules` — event detection rules and severity
10. `security_alerts` — alert lifecycle and assignment
11. `incidents` — incident case management
12. `evidence_refs` — evidence URI, hash, classification, and retention
13. `access_reviews` — periodic access review decisions and exceptions

## Reports and SQL challenges

- Suspicious access report
- Privileged activity timeline
- Access review exceptions
- Incident evidence index
- Compliance KPI summary
- Correlation of authentication and database events by IP/time
- Failed-login burst analysis with window functions
- Privilege-change sequencing with `LAG()`
- Expiring grant report
- Service-account credential rotation report
- Access-review completion rate
- Audit completeness metrics
- `EXPLAIN` plan for actor/time audit retrieval
- Least-privilege review of high-risk grants

## Important implementation notes

- The script targets MySQL 8.0+ and uses InnoDB, foreign keys, CHECK constraints, views, CTE/window-function-compatible SQL, and date/time functions.
- The setup script drops and recreates the project's tables so it can be rerun. Do not run it against a database containing data you need to preserve.
- Sample usernames, email addresses, IP addresses, and evidence URIs are fictional demonstration data.
- The `evidence_refs` table stores evidence references and hashes, not raw evidence files. Store actual evidence in a controlled repository with appropriate access controls.
- Database audit capture is represented by the `db_audit_events` repository table. Production capture requires a trusted audit source (for example, database audit logging or an approved audit pipeline) and controlled write-only ingestion credentials. A table alone does not guarantee tamper-proof logging.
- Row-level security and dynamic data masking are not provided as native general-purpose features in the same way across all MySQL editions/configurations. Enforce least privilege with database users, grants, views, and application controls; validate the exact controls supported by your deployment.
- The SQL examples are a learning/demo foundation, not a complete production SIEM, IAM, or compliance certification solution.
