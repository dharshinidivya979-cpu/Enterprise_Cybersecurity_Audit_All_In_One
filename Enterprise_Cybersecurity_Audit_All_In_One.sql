-- =============================================================
-- ENTERPRISE CYBERSECURITY & DATABASE AUDIT INTELLIGENCE
-- ALL-IN-ONE PROJECT SCRIPT | MySQL 8.0+
-- Run this file in MySQL Workbench.
--
-- WARNING: The setup section drops and recreates the project tables.
-- Do not run against a database containing data you need to keep.
-- =============================================================

CREATE DATABASE IF NOT EXISTS enterprise_cybersecurity_audit
  CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
USE enterprise_cybersecurity_audit;

SET FOREIGN_KEY_CHECKS = 0;
DROP VIEW IF EXISTS vw_suspicious_access;
DROP VIEW IF EXISTS vw_privileged_activity_timeline;
DROP VIEW IF EXISTS vw_access_review_exceptions;
DROP VIEW IF EXISTS vw_compliance_kpis;
DROP TABLE IF EXISTS evidence_refs;
DROP TABLE IF EXISTS incidents;
DROP TABLE IF EXISTS security_alerts;
DROP TABLE IF EXISTS alert_rules;
DROP TABLE IF EXISTS db_audit_events;
DROP TABLE IF EXISTS privilege_requests;
DROP TABLE IF EXISTS auth_events;
DROP TABLE IF EXISTS role_grants;
DROP TABLE IF EXISTS permissions;
DROP TABLE IF EXISTS roles;
DROP TABLE IF EXISTS service_accounts;
DROP TABLE IF EXISTS identities;
DROP TABLE IF EXISTS access_reviews;
SET FOREIGN_KEY_CHECKS = 1;

-- 1. Human, machine, and service identities
CREATE TABLE identities (
    identity_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(100) NOT NULL UNIQUE,
    display_name VARCHAR(150) NOT NULL,
    email VARCHAR(190) UNIQUE,
    identity_type ENUM('HUMAN','SERVICE','SYSTEM') NOT NULL DEFAULT 'HUMAN',
    department VARCHAR(120),
    identity_status ENUM('ACTIVE','SUSPENDED','DISABLED') NOT NULL DEFAULT 'ACTIVE',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_reviewed_at DATETIME NULL,
    INDEX idx_identity_status_type (identity_status, identity_type)
) ENGINE=InnoDB;

-- 2. Service-account metadata is separated from ordinary identities
CREATE TABLE service_accounts (
    service_account_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    identity_id BIGINT UNSIGNED NOT NULL UNIQUE,
    service_name VARCHAR(150) NOT NULL,
    owner_identity_id BIGINT UNSIGNED NULL,
    purpose VARCHAR(500) NOT NULL,
    credential_rotation_due DATE,
    last_credential_rotated_at DATETIME,
    environment ENUM('DEV','TEST','STAGING','PRODUCTION') NOT NULL DEFAULT 'DEV',
    CONSTRAINT fk_service_identity FOREIGN KEY (identity_id)
      REFERENCES identities(identity_id) ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT fk_service_owner FOREIGN KEY (owner_identity_id)
      REFERENCES identities(identity_id) ON UPDATE CASCADE ON DELETE SET NULL,
    INDEX idx_service_rotation_due (credential_rotation_due)
) ENGINE=InnoDB;

-- 3. Role catalogue
CREATE TABLE roles (
    role_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    role_code VARCHAR(80) NOT NULL UNIQUE,
    role_name VARCHAR(120) NOT NULL,
    risk_level ENUM('LOW','MEDIUM','HIGH','CRITICAL') NOT NULL DEFAULT 'LOW',
    is_privileged BOOLEAN NOT NULL DEFAULT FALSE,
    description VARCHAR(500),
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- 4. Permission catalogue
CREATE TABLE permissions (
    permission_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    permission_code VARCHAR(100) NOT NULL UNIQUE,
    permission_name VARCHAR(150) NOT NULL,
    resource_type VARCHAR(100) NOT NULL,
    action_name ENUM('READ','INSERT','UPDATE','DELETE','EXECUTE','ADMIN','ALL') NOT NULL,
    sensitivity ENUM('PUBLIC','INTERNAL','CONFIDENTIAL','RESTRICTED') NOT NULL DEFAULT 'INTERNAL',
    description VARCHAR(500),
    INDEX idx_permission_resource_action (resource_type, action_name)
) ENGINE=InnoDB;

-- 5. Role grants: records who received which role/permission and on what resource
CREATE TABLE role_grants (
    grant_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    identity_id BIGINT UNSIGNED NOT NULL,
    role_id BIGINT UNSIGNED NOT NULL,
    permission_id BIGINT UNSIGNED NOT NULL,
    resource_name VARCHAR(190) NOT NULL,
    granted_by BIGINT UNSIGNED NOT NULL,
    granted_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    valid_from DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    valid_until DATETIME NULL,
    grant_status ENUM('ACTIVE','REVOKED','EXPIRED','PENDING') NOT NULL DEFAULT 'ACTIVE',
    justification VARCHAR(500),
    CONSTRAINT fk_grant_identity FOREIGN KEY (identity_id)
      REFERENCES identities(identity_id) ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT fk_grant_role FOREIGN KEY (role_id)
      REFERENCES roles(role_id) ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT fk_grant_permission FOREIGN KEY (permission_id)
      REFERENCES permissions(permission_id) ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT fk_grant_approver FOREIGN KEY (granted_by)
      REFERENCES identities(identity_id) ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT chk_grant_dates CHECK (valid_until IS NULL OR valid_until >= valid_from),
    INDEX idx_grants_identity_status (identity_id, grant_status),
    INDEX idx_grants_role_status (role_id, grant_status),
    INDEX idx_grants_resource (resource_name)
) ENGINE=InnoDB;

-- 6. Authentication attempts and sessions
CREATE TABLE auth_events (
    auth_event_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    identity_id BIGINT UNSIGNED NULL,
    username_attempted VARCHAR(100) NOT NULL,
    event_type ENUM('LOGIN','LOGOUT','MFA_CHALLENGE','PASSWORD_RESET','TOKEN_ISSUED') NOT NULL,
    auth_result ENUM('SUCCESS','FAILURE','CHALLENGE','BLOCKED') NOT NULL,
    event_time DATETIME(3) NOT NULL,
    source_ip VARCHAR(45) NOT NULL,
    user_agent VARCHAR(500),
    location_label VARCHAR(150),
    session_id VARCHAR(128),
    failure_reason VARCHAR(250),
    CONSTRAINT fk_auth_identity FOREIGN KEY (identity_id)
      REFERENCES identities(identity_id) ON UPDATE CASCADE ON DELETE SET NULL,
    INDEX idx_auth_username_time (username_attempted, event_time),
    INDEX idx_auth_ip_time (source_ip, event_time),
    INDEX idx_auth_result_time (auth_result, event_time)
) ENGINE=InnoDB;

-- 7. Privileged-access request and approval workflow
CREATE TABLE privilege_requests (
    request_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    requester_identity_id BIGINT UNSIGNED NOT NULL,
    approver_identity_id BIGINT UNSIGNED NULL,
    role_id BIGINT UNSIGNED NOT NULL,
    resource_name VARCHAR(190) NOT NULL,
    request_reason VARCHAR(1000) NOT NULL,
    requested_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    decision_at DATETIME NULL,
    access_start DATETIME NULL,
    access_end DATETIME NULL,
    request_status ENUM('PENDING','APPROVED','REJECTED','REVOKED','EXPIRED') NOT NULL DEFAULT 'PENDING',
    CONSTRAINT fk_requester FOREIGN KEY (requester_identity_id)
      REFERENCES identities(identity_id) ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT fk_request_approver FOREIGN KEY (approver_identity_id)
      REFERENCES identities(identity_id) ON UPDATE CASCADE ON DELETE SET NULL,
    CONSTRAINT fk_request_role FOREIGN KEY (role_id)
      REFERENCES roles(role_id) ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT chk_request_access_dates CHECK (
      access_end IS NULL OR access_start IS NULL OR access_end >= access_start
    ),
    INDEX idx_requests_status_date (request_status, requested_at),
    INDEX idx_requests_requester (requester_identity_id, requested_at)
) ENGINE=InnoDB;

-- 8. Database activity/configuration audit trail
CREATE TABLE db_audit_events (
    audit_event_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    identity_id BIGINT UNSIGNED NULL,
    actor_username VARCHAR(100) NOT NULL,
    event_time DATETIME(3) NOT NULL,
    database_name VARCHAR(128) NOT NULL,
    schema_object VARCHAR(190),
    object_type ENUM('TABLE','VIEW','PROCEDURE','USER','ROLE','CONFIGURATION','OTHER') NOT NULL DEFAULT 'OTHER',
    action_name ENUM('SELECT','INSERT','UPDATE','DELETE','CREATE','ALTER','DROP','GRANT','REVOKE','LOGIN','OTHER') NOT NULL,
    source_ip VARCHAR(45),
    query_fingerprint VARCHAR(128),
    affected_rows BIGINT UNSIGNED NOT NULL DEFAULT 0,
    success BOOLEAN NOT NULL DEFAULT TRUE,
    details TEXT,
    CONSTRAINT fk_audit_identity FOREIGN KEY (identity_id)
      REFERENCES identities(identity_id) ON UPDATE CASCADE ON DELETE SET NULL,
    INDEX idx_audit_actor_time (actor_username, event_time),
    INDEX idx_audit_object_time (database_name, schema_object, event_time),
    INDEX idx_audit_action_time (action_name, event_time)
) ENGINE=InnoDB;

-- 9. Rules used to classify suspicious security events
CREATE TABLE alert_rules (
    alert_rule_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    rule_code VARCHAR(80) NOT NULL UNIQUE,
    rule_name VARCHAR(150) NOT NULL,
    event_category ENUM('AUTH','PRIVILEGE','DATABASE','ACCESS_REVIEW','SERVICE_ACCOUNT') NOT NULL,
    threshold_count INT UNSIGNED NOT NULL DEFAULT 1,
    window_minutes INT UNSIGNED NOT NULL DEFAULT 15,
    severity ENUM('LOW','MEDIUM','HIGH','CRITICAL') NOT NULL DEFAULT 'MEDIUM',
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    rule_description VARCHAR(500),
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- 10. Alert lifecycle
CREATE TABLE security_alerts (
    security_alert_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    alert_rule_id BIGINT UNSIGNED NULL,
    identity_id BIGINT UNSIGNED NULL,
    alert_title VARCHAR(180) NOT NULL,
    alert_description TEXT NOT NULL,
    severity ENUM('LOW','MEDIUM','HIGH','CRITICAL') NOT NULL,
    source_ip VARCHAR(45),
    first_seen_at DATETIME(3) NOT NULL,
    last_seen_at DATETIME(3) NOT NULL,
    occurrence_count INT UNSIGNED NOT NULL DEFAULT 1,
    alert_status ENUM('OPEN','ACKNOWLEDGED','INVESTIGATING','RESOLVED','FALSE_POSITIVE') NOT NULL DEFAULT 'OPEN',
    assigned_to BIGINT UNSIGNED NULL,
    resolved_at DATETIME NULL,
    CONSTRAINT fk_alert_rule FOREIGN KEY (alert_rule_id)
      REFERENCES alert_rules(alert_rule_id) ON UPDATE CASCADE ON DELETE SET NULL,
    CONSTRAINT fk_security_alert_identity FOREIGN KEY (identity_id)
      REFERENCES identities(identity_id) ON UPDATE CASCADE ON DELETE SET NULL,
    CONSTRAINT fk_alert_assignee FOREIGN KEY (assigned_to)
      REFERENCES identities(identity_id) ON UPDATE CASCADE ON DELETE SET NULL,
    CONSTRAINT chk_alert_times CHECK (last_seen_at >= first_seen_at),
    INDEX idx_alert_status_severity (alert_status, severity),
    INDEX idx_alert_identity_time (identity_id, first_seen_at)
) ENGINE=InnoDB;

-- 11. Incident case management
CREATE TABLE incidents (
    incident_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    incident_number VARCHAR(60) NOT NULL UNIQUE,
    incident_title VARCHAR(180) NOT NULL,
    incident_type ENUM('ACCOUNT_COMPROMISE','PRIVILEGE_MISUSE','DATA_ACCESS','CONFIGURATION_CHANGE','BRUTE_FORCE','OTHER') NOT NULL,
    severity ENUM('LOW','MEDIUM','HIGH','CRITICAL') NOT NULL,
    incident_status ENUM('OPEN','TRIAGED','CONTAINED','ERADICATED','RECOVERED','CLOSED') NOT NULL DEFAULT 'OPEN',
    lead_identity_id BIGINT UNSIGNED NULL,
    opened_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    contained_at DATETIME NULL,
    closed_at DATETIME NULL,
    root_cause TEXT,
    impact_summary TEXT,
    CONSTRAINT fk_incident_lead FOREIGN KEY (lead_identity_id)
      REFERENCES identities(identity_id) ON UPDATE CASCADE ON DELETE SET NULL,
    INDEX idx_incident_status_severity (incident_status, severity),
    INDEX idx_incident_opened (opened_at)
) ENGINE=InnoDB;

-- 12. Evidence references (store a URI/hash, not the sensitive evidence payload)
CREATE TABLE evidence_refs (
    evidence_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    incident_id BIGINT UNSIGNED NOT NULL,
    evidence_type ENUM('LOG_EXPORT','SCREENSHOT','QUERY_RESULT','CONFIG_SNAPSHOT','TICKET','OTHER') NOT NULL,
    evidence_label VARCHAR(180) NOT NULL,
    storage_uri VARCHAR(1000) NOT NULL,
    sha256_hash CHAR(64),
    collected_by BIGINT UNSIGNED NOT NULL,
    collected_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    retention_until DATE,
    classification ENUM('INTERNAL','CONFIDENTIAL','RESTRICTED') NOT NULL DEFAULT 'CONFIDENTIAL',
    CONSTRAINT fk_evidence_incident FOREIGN KEY (incident_id)
      REFERENCES incidents(incident_id) ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT fk_evidence_collector FOREIGN KEY (collected_by)
      REFERENCES identities(identity_id) ON UPDATE CASCADE ON DELETE RESTRICT,
    INDEX idx_evidence_incident_date (incident_id, collected_at),
    INDEX idx_evidence_retention (retention_until)
) ENGINE=InnoDB;

-- 13. Periodic access review and exception tracking
CREATE TABLE access_reviews (
    access_review_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    identity_id BIGINT UNSIGNED NOT NULL,
    grant_id BIGINT UNSIGNED NOT NULL,
    reviewer_identity_id BIGINT UNSIGNED NOT NULL,
    review_period_start DATE NOT NULL,
    review_period_end DATE NOT NULL,
    reviewed_at DATETIME NULL,
    review_decision ENUM('PENDING','RETAIN','REVOKE','MODIFY') NOT NULL DEFAULT 'PENDING',
    exception_reason VARCHAR(700),
    remediation_due DATE,
    CONSTRAINT fk_review_identity FOREIGN KEY (identity_id)
      REFERENCES identities(identity_id) ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT fk_review_grant FOREIGN KEY (grant_id)
      REFERENCES role_grants(grant_id) ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT fk_review_reviewer FOREIGN KEY (reviewer_identity_id)
      REFERENCES identities(identity_id) ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT chk_review_period CHECK (review_period_end >= review_period_start),
    INDEX idx_review_decision_due (review_decision, remediation_due),
    INDEX idx_review_identity_period (identity_id, review_period_end)
) ENGINE=InnoDB;

-- =============================================================
-- SAMPLE DATA
-- =============================================================

INSERT INTO identities
(identity_id, username, display_name, email, identity_type, department, identity_status)
VALUES
(1, 'admin.jaya', 'Jaya Admin', 'jaya.admin@example.test', 'HUMAN', 'IT Security', 'ACTIVE'),
(2, 'analyst.kiran', 'Kiran Analyst', 'kiran.analyst@example.test', 'HUMAN', 'Security Operations', 'ACTIVE'),
(3, 'dev.arun', 'Arun Developer', 'arun.dev@example.test', 'HUMAN', 'Engineering', 'ACTIVE'),
(4, 'svc_reporting', 'Reporting Service', 'svc.reporting@example.test', 'SERVICE', 'Data Platform', 'ACTIVE'),
(5, 'auditor.maya', 'Maya Auditor', 'maya.auditor@example.test', 'HUMAN', 'Compliance', 'ACTIVE');

INSERT INTO service_accounts
(service_account_id, identity_id, service_name, owner_identity_id, purpose,
 credential_rotation_due, last_credential_rotated_at, environment)
VALUES
(1, 4, 'Nightly Reporting Service', 1, 'Runs scheduled read-only reporting jobs',
 '2027-01-15', '2026-10-15 10:00:00', 'PRODUCTION');

INSERT INTO roles
(role_id, role_code, role_name, risk_level, is_privileged, description)
VALUES
(1, 'DB_READER', 'Database Reader', 'LOW', FALSE, 'Read approved reporting data'),
(2, 'DB_OPERATOR', 'Database Operator', 'HIGH', TRUE, 'Perform controlled database operations'),
(3, 'SECURITY_ADMIN', 'Security Administrator', 'CRITICAL', TRUE, 'Manage security configuration and access'),
(4, 'AUDITOR', 'Auditor', 'MEDIUM', FALSE, 'Review audit evidence and access decisions');

INSERT INTO permissions
(permission_id, permission_code, permission_name, resource_type, action_name, sensitivity, description)
VALUES
(1, 'REPORT_READ', 'Read reports', 'REPORT', 'READ', 'INTERNAL', 'Read approved reports'),
(2, 'DB_UPDATE', 'Update database records', 'DATABASE', 'UPDATE', 'CONFIDENTIAL', 'Update authorized application records'),
(3, 'USER_ADMIN', 'Administer database users', 'DATABASE_USER', 'ADMIN', 'RESTRICTED', 'Manage database identities and grants'),
(4, 'AUDIT_READ', 'Read audit events', 'AUDIT_LOG', 'READ', 'RESTRICTED', 'Read security audit records');

INSERT INTO role_grants
(grant_id, identity_id, role_id, permission_id, resource_name, granted_by, valid_from, valid_until, grant_status, justification)
VALUES
(1, 3, 1, 1, 'sales_reporting', 1, '2026-01-01 00:00:00', NULL, 'ACTIVE', 'Developer reporting access'),
(2, 3, 2, 2, 'customer_db', 1, '2026-11-01 00:00:00', '2026-12-31 23:59:59', 'ACTIVE', 'Temporary release support'),
(3, 1, 3, 3, 'enterprise_cybersecurity_audit', 1, '2026-01-01 00:00:00', NULL, 'ACTIVE', 'Security administration'),
(4, 5, 4, 4, 'enterprise_cybersecurity_audit', 1, '2026-01-01 00:00:00', NULL, 'ACTIVE', 'Compliance evidence review'),
(5, 4, 1, 1, 'daily_metrics', 1, '2026-01-01 00:00:00', NULL, 'ACTIVE', 'Service reporting');

INSERT INTO auth_events
(auth_event_id, identity_id, username_attempted, event_type, auth_result, event_time,
 source_ip, user_agent, location_label, session_id, failure_reason)
VALUES
(1, 3, 'dev.arun', 'LOGIN', 'SUCCESS', '2026-12-01 08:00:00.000', '10.10.1.25', 'Chrome', 'Chennai Office', 'S-1001', NULL),
(2, 3, 'dev.arun', 'LOGIN', 'FAILURE', '2026-12-01 08:03:00.000', '203.0.113.44', 'Unknown Client', 'External', NULL, 'Invalid password'),
(3, 3, 'dev.arun', 'LOGIN', 'FAILURE', '2026-12-01 08:04:00.000', '203.0.113.44', 'Unknown Client', 'External', NULL, 'Invalid password'),
(4, 3, 'dev.arun', 'LOGIN', 'FAILURE', '2026-12-01 08:05:00.000', '203.0.113.44', 'Unknown Client', 'External', NULL, 'Invalid password'),
(5, 1, 'admin.jaya', 'LOGIN', 'SUCCESS', '2026-12-01 09:00:00.000', '10.10.1.10', 'Edge', 'Chennai Office', 'S-2001', NULL),
(6, 4, 'svc_reporting', 'LOGIN', 'SUCCESS', '2026-12-01 09:15:00.000', '10.10.2.20', 'Service Agent', 'Production Network', 'S-3001', NULL);

INSERT INTO privilege_requests
(request_id, requester_identity_id, approver_identity_id, role_id, resource_name, request_reason,
 requested_at, decision_at, access_start, access_end, request_status)
VALUES
(1, 3, 1, 2, 'customer_db', 'Temporary release support window',
 '2026-11-01 09:00:00', '2026-11-01 10:00:00', '2026-11-01 10:00:00',
 '2026-12-31 23:59:59', 'APPROVED'),
(2, 2, NULL, 3, 'identity_registry', 'Investigate access-control incident',
 '2026-12-01 11:00:00', NULL, NULL, NULL, 'PENDING');

INSERT INTO db_audit_events
(audit_event_id, identity_id, actor_username, event_time, database_name, schema_object,
 object_type, action_name, source_ip, query_fingerprint, affected_rows, success, details)
VALUES
(1, 3, 'dev.arun', '2026-12-01 08:10:00.000', 'customer_db', 'customer_profile',
 'TABLE', 'SELECT', '10.10.1.25', 'fp-read-001', 25, TRUE, 'Routine application lookup'),
(2, 3, 'dev.arun', '2026-12-01 08:12:00.000', 'customer_db', 'customer_profile',
 'TABLE', 'UPDATE', '10.10.1.25', 'fp-update-002', 2, TRUE, 'Approved application update'),
(3, 1, 'admin.jaya', '2026-12-01 09:05:00.000', 'mysql', 'user_accounts',
 'USER', 'GRANT', '10.10.1.10', 'fp-grant-003', 1, TRUE, 'Administrative permission grant'),
(4, NULL, 'unknown_actor', '2026-12-01 09:20:00.000', 'customer_db', 'customer_profile',
 'TABLE', 'DELETE', '203.0.113.44', 'fp-delete-004', 0, FALSE, 'Rejected unauthorized delete attempt');

-- Correct the intentionally unknown actor row to a NULL identity reference.
UPDATE db_audit_events SET identity_id = NULL
WHERE audit_event_id = 4;

INSERT INTO alert_rules
(alert_rule_id, rule_code, rule_name, event_category, threshold_count, window_minutes, severity, is_enabled, rule_description)
VALUES
(1, 'AUTH_FAIL_BURST', 'Repeated failed logins', 'AUTH', 3, 10, 'HIGH', TRUE, 'Multiple failed login attempts in a short period'),
(2, 'PRIV_ROLE_CHANGE', 'Privileged role change', 'PRIVILEGE', 1, 60, 'CRITICAL', TRUE, 'Privileged role assignment or removal'),
(3, 'AUDIT_DELETE_ATTEMPT', 'Audit-sensitive delete attempt', 'DATABASE', 1, 15, 'CRITICAL', TRUE, 'Attempt to delete sensitive records');

INSERT INTO security_alerts
(security_alert_id, alert_rule_id, identity_id, alert_title, alert_description, severity,
 source_ip, first_seen_at, last_seen_at, occurrence_count, alert_status, assigned_to)
VALUES
(1, 1, 3, 'Repeated authentication failures',
 'Three failed login attempts detected for dev.arun from one external IP address.',
 'HIGH', '203.0.113.44', '2026-12-01 08:03:00.000', '2026-12-01 08:05:00.000', 3, 'INVESTIGATING', 2),
(2, 3, NULL, 'Rejected database delete attempt',
 'A failed DELETE attempt was recorded against customer_profile.',
 'CRITICAL', '203.0.113.44', '2026-12-01 09:20:00.000', '2026-12-01 09:20:00.000', 1, 'OPEN', 2);

INSERT INTO incidents
(incident_id, incident_number, incident_title, incident_type, severity, incident_status,
 lead_identity_id, opened_at, root_cause, impact_summary)
VALUES
(1, 'INC-2026-001', 'Suspicious login and database activity',
 'BRUTE_FORCE', 'HIGH', 'TRIAGED', 2, '2026-12-01 08:10:00',
 'Under investigation; repeated authentication failures preceded a rejected database operation.',
 'Potential unauthorized access attempt; no successful unauthorized change confirmed.');

INSERT INTO evidence_refs
(evidence_id, incident_id, evidence_type, evidence_label, storage_uri, sha256_hash,
 collected_by, collected_at, retention_until, classification)
VALUES
(1, 1, 'LOG_EXPORT', 'Authentication event export',
 'evidence://INC-2026-001/auth-events.csv',
 REPEAT('a', 64), 2, '2026-12-01 10:00:00', '2027-12-01', 'RESTRICTED'),
(2, 1, 'QUERY_RESULT', 'Database audit event extract',
 'evidence://INC-2026-001/db-audit.csv',
 REPEAT('b', 64), 2, '2026-12-01 10:10:00', '2027-12-01', 'RESTRICTED');

INSERT INTO access_reviews
(access_review_id, identity_id, grant_id, reviewer_identity_id, review_period_start,
 review_period_end, reviewed_at, review_decision, exception_reason, remediation_due)
VALUES
(1, 3, 1, 5, '2026-10-01', '2026-12-31', '2026-12-01 12:00:00', 'RETAIN', NULL, NULL),
(2, 3, 2, 5, '2026-10-01', '2026-12-31', '2026-12-01 12:05:00', 'REVOKE',
 'Temporary elevated access requires confirmation of removal at end of support window.',
 '2027-01-02'),
(3, 4, 5, 5, '2026-10-01', '2026-12-31', NULL, 'PENDING', NULL, '2026-12-15');

-- =============================================================
-- REPORT VIEWS
-- =============================================================

CREATE VIEW vw_suspicious_access AS
SELECT
    ae.username_attempted,
    ae.source_ip,
    DATE(ae.event_time) AS event_date,
    COUNT(*) AS failed_attempts,
    MIN(ae.event_time) AS first_failure,
    MAX(ae.event_time) AS last_failure,
    GROUP_CONCAT(DISTINCT ae.failure_reason ORDER BY ae.failure_reason SEPARATOR '; ') AS failure_reasons
FROM auth_events ae
WHERE ae.auth_result IN ('FAILURE','BLOCKED')
GROUP BY ae.username_attempted, ae.source_ip, DATE(ae.event_time);

CREATE VIEW vw_privileged_activity_timeline AS
SELECT
    dae.audit_event_id,
    dae.event_time,
    dae.actor_username,
    dae.database_name,
    dae.schema_object,
    dae.action_name,
    dae.source_ip,
    dae.success,
    r.role_code,
    r.is_privileged
FROM db_audit_events dae
LEFT JOIN role_grants rg
    ON rg.identity_id = dae.identity_id
   AND rg.grant_status = 'ACTIVE'
LEFT JOIN roles r ON r.role_id = rg.role_id
WHERE dae.action_name IN ('GRANT','REVOKE','CREATE','ALTER','DROP','DELETE','UPDATE');

CREATE VIEW vw_access_review_exceptions AS
SELECT
    ar.access_review_id,
    i.username,
    i.display_name,
    r.role_code,
    rg.resource_name,
    ar.review_decision,
    ar.exception_reason,
    ar.remediation_due,
    ar.review_period_end
FROM access_reviews ar
JOIN identities i ON i.identity_id = ar.identity_id
JOIN role_grants rg ON rg.grant_id = ar.grant_id
JOIN roles r ON r.role_id = rg.role_id
WHERE ar.review_decision IN ('PENDING','REVOKE','MODIFY');

CREATE VIEW vw_compliance_kpis AS
SELECT
    (SELECT COUNT(*) FROM identities WHERE identity_status = 'ACTIVE') AS active_identities,
    (SELECT COUNT(*) FROM role_grants WHERE grant_status = 'ACTIVE') AS active_grants,
    (SELECT COUNT(*) FROM roles WHERE is_privileged = TRUE) AS privileged_role_types,
    (SELECT COUNT(*) FROM security_alerts WHERE alert_status IN ('OPEN','ACKNOWLEDGED','INVESTIGATING')) AS unresolved_alerts,
    (SELECT COUNT(*) FROM incidents WHERE incident_status <> 'CLOSED') AS open_incidents,
    (SELECT COUNT(*) FROM access_reviews WHERE review_decision = 'PENDING') AS pending_access_reviews,
    (SELECT COUNT(*) FROM evidence_refs WHERE retention_until < CURRENT_DATE()) AS evidence_past_retention;

-- =============================================================
-- REPORTS / SQL CHALLENGES
-- =============================================================

-- 1. Suspicious access report
SELECT * FROM vw_suspicious_access
ORDER BY failed_attempts DESC, last_failure DESC;

-- 2. Privileged activity timeline
SELECT * FROM vw_privileged_activity_timeline
ORDER BY event_time DESC;

-- 3. Access review exceptions
SELECT * FROM vw_access_review_exceptions
ORDER BY remediation_due;

-- 4. Incident evidence index
SELECT i.incident_number, i.incident_title, e.evidence_type, e.evidence_label,
       e.storage_uri, e.sha256_hash, e.collected_at, e.retention_until, e.classification
FROM incidents i
JOIN evidence_refs e ON e.incident_id = i.incident_id
ORDER BY i.incident_number, e.collected_at;

-- 5. Compliance KPI report
SELECT * FROM vw_compliance_kpis;

-- 6. Correlate failed authentication and database events by source IP and time.
SELECT
    a.username_attempted,
    a.source_ip,
    a.event_time AS failed_login_time,
    d.actor_username,
    d.action_name,
    d.database_name,
    d.schema_object,
    d.event_time AS database_event_time
FROM auth_events a
JOIN db_audit_events d
  ON d.source_ip = a.source_ip
 AND d.event_time BETWEEN a.event_time AND DATE_ADD(a.event_time, INTERVAL 30 MINUTE)
WHERE a.auth_result IN ('FAILURE','BLOCKED')
ORDER BY a.event_time, d.event_time;

-- 7. Detect bursts of failed logins using a rolling 10-minute window.
SELECT username_attempted, source_ip, event_time,
       COUNT(*) OVER (
           PARTITION BY username_attempted, source_ip
           ORDER BY event_time
           RANGE BETWEEN INTERVAL 10 MINUTE PRECEDING AND CURRENT ROW
       ) AS failures_in_previous_10_minutes
FROM auth_events
WHERE auth_result IN ('FAILURE','BLOCKED')
ORDER BY username_attempted, source_ip, event_time;

-- 8. Identify privilege changes and previous event for each actor.
SELECT actor_username, event_time, action_name, database_name, schema_object,
       LAG(action_name) OVER (
           PARTITION BY actor_username ORDER BY event_time
       ) AS previous_action,
       LAG(event_time) OVER (
           PARTITION BY actor_username ORDER BY event_time
       ) AS previous_action_time
FROM db_audit_events
WHERE action_name IN ('GRANT','REVOKE','CREATE','ALTER','DROP')
ORDER BY actor_username, event_time;

-- 9. List active grants that are expired or due to expire within 30 days.
SELECT i.username, r.role_code, p.permission_code, rg.resource_name,
       rg.valid_until, rg.grant_status
FROM role_grants rg
JOIN identities i ON i.identity_id = rg.identity_id
JOIN roles r ON r.role_id = rg.role_id
JOIN permissions p ON p.permission_id = rg.permission_id
WHERE rg.grant_status = 'ACTIVE'
  AND rg.valid_until IS NOT NULL
  AND rg.valid_until < DATE_ADD(CURRENT_DATE(), INTERVAL 30 DAY)
ORDER BY rg.valid_until;

-- 10. Service-account credential rotation report.
SELECT i.username, sa.service_name, sa.environment, sa.credential_rotation_due,
       CASE
         WHEN sa.credential_rotation_due < CURRENT_DATE() THEN 'OVERDUE'
         WHEN sa.credential_rotation_due <= DATE_ADD(CURRENT_DATE(), INTERVAL 30 DAY) THEN 'DUE_SOON'
         ELSE 'CURRENT'
       END AS rotation_status
FROM service_accounts sa
JOIN identities i ON i.identity_id = sa.identity_id
ORDER BY sa.credential_rotation_due;

-- 11. Access review completion rate.
SELECT
    COUNT(*) AS total_reviews,
    SUM(review_decision <> 'PENDING') AS completed_reviews,
    SUM(review_decision = 'PENDING') AS pending_reviews,
    ROUND(100 * SUM(review_decision <> 'PENDING') / NULLIF(COUNT(*), 0), 2) AS completion_percentage
FROM access_reviews;

-- 12. Audit completeness: compare event counts by action and success status.
SELECT action_name, success, COUNT(*) AS event_count,
       SUM(affected_rows) AS total_affected_rows
FROM db_audit_events
GROUP BY action_name, success
ORDER BY event_count DESC;

-- 13. Inspect query access path for an actor/time audit lookup.
EXPLAIN
SELECT audit_event_id, event_time, action_name, database_name, schema_object
FROM db_audit_events
WHERE actor_username = 'dev.arun'
  AND event_time >= '2026-12-01 00:00:00'
  AND event_time <  '2026-12-02 00:00:00'
ORDER BY event_time;

-- 14. Basic least-privilege review: active grants with high/critical roles.
SELECT i.username, i.display_name, r.role_code, r.risk_level,
       p.permission_code, p.sensitivity, rg.resource_name, rg.granted_at
FROM role_grants rg
JOIN identities i ON i.identity_id = rg.identity_id
JOIN roles r ON r.role_id = rg.role_id
JOIN permissions p ON p.permission_id = rg.permission_id
WHERE rg.grant_status = 'ACTIVE'
  AND r.risk_level IN ('HIGH','CRITICAL')
ORDER BY r.risk_level DESC, i.username;

-- Final setup verification
SELECT 'Enterprise Cybersecurity & Database Audit Intelligence setup complete' AS setup_status;
SELECT
  (SELECT COUNT(*) FROM identities) AS identities,
  (SELECT COUNT(*) FROM roles) AS roles,
  (SELECT COUNT(*) FROM permissions) AS permissions,
  (SELECT COUNT(*) FROM auth_events) AS auth_events,
  (SELECT COUNT(*) FROM db_audit_events) AS db_audit_events,
  (SELECT COUNT(*) FROM security_alerts) AS security_alerts,
  (SELECT COUNT(*) FROM incidents) AS incidents;
