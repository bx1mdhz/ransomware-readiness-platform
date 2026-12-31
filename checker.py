"""Ransomware Readiness Platform — offline auditor.

Analyses only the text you provide, locally, with the Python standard
library. It never connects to any server, never runs the audited software
and needs no credentials. Secret-looking values are redacted from every
finding and the raw input is never stored — only a summary + findings.
"""
import re

SEVERITY_POINTS = {"critical": 20, "high": 12, "medium": 6, "low": 2, "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Each rule: id, title, severity, category, kind, key, values, good, fix.
# kind: eq / contains / missing / lt / gt (see _triggered).
RULES = [{'id': 'ransomware-readiness-port-publicly-exposed', 'title': 'Ransomware readiness port n/a is publicly exposed', 'severity': 'critical', 'category': 'network', 'kind': 'eq', 'key': 'ransomware_readiness_port_publicly_exposed', 'values': ['true'], 'good': 'false', 'fix': 'Set ransomware_readiness_port_publicly_exposed = false and verify it in your own configuration.'}, {'id': 'authentication-enabled', 'title': 'Authentication is disabled', 'severity': 'critical', 'category': 'auth', 'kind': 'eq', 'key': 'authentication_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Set authentication_enabled = true and verify it in your own configuration.'}, {'id': 'anonymous-access-allowed', 'title': 'Anonymous access is allowed', 'severity': 'critical', 'category': 'auth', 'kind': 'eq', 'key': 'anonymous_access_allowed', 'values': ['true'], 'good': 'false', 'fix': 'Set anonymous_access_allowed = false and verify it in your own configuration.'}, {'id': 'default-credentials-in-use', 'title': 'Default/example credentials are still in use', 'severity': 'critical', 'category': 'auth', 'kind': 'eq', 'key': 'default_credentials_in_use', 'values': ['true'], 'good': 'false', 'fix': 'Set default_credentials_in_use = false and verify it in your own configuration.'}, {'id': 'admin-user-shared', 'title': 'Admin account is shared by many people', 'severity': 'high', 'category': 'auth', 'kind': 'eq', 'key': 'admin_user_shared', 'values': ['true'], 'good': 'false', 'fix': 'Set admin_user_shared = false and verify it in your own configuration.'}, {'id': 'least-privilege-roles-configured', 'title': 'Least-privilege roles are not configured', 'severity': 'high', 'category': 'auth', 'kind': 'eq', 'key': 'least_privilege_roles_configured', 'values': ['false'], 'good': 'true', 'fix': 'Set least_privilege_roles_configured = true and verify it in your own configuration.'}, {'id': 'read-only-users-separated', 'title': 'Read-only and write users are not separated', 'severity': 'medium', 'category': 'auth', 'kind': 'eq', 'key': 'read_only_users_separated', 'values': ['false'], 'good': 'true', 'fix': 'Set read_only_users_separated = true and verify it in your own configuration.'}, {'id': 'password-policy-enforced', 'title': 'No password policy is enforced', 'severity': 'medium', 'category': 'auth', 'kind': 'eq', 'key': 'password_policy_enforced', 'values': ['false'], 'good': 'true', 'fix': 'Set password_policy_enforced = true and verify it in your own configuration.'}, {'id': 'tls-enabled', 'title': 'TLS is disabled for client connections', 'severity': 'high', 'category': 'tls', 'kind': 'eq', 'key': 'tls_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Set tls_enabled = true and verify it in your own configuration.'}, {'id': 'tls-min-version', 'title': 'Old TLS minimum version allowed', 'severity': 'high', 'category': 'tls', 'kind': 'contains', 'key': 'tls_min_version', 'values': ['tls1.0'], 'good': 'tls1.2', 'fix': 'Change tls_min_version away from tls1.0 (for example: tls1.2).'}, {'id': 'tls-verify-disabled', 'title': 'TLS certificate verification is disabled', 'severity': 'high', 'category': 'tls', 'kind': 'eq', 'key': 'tls_verify_disabled', 'values': ['true'], 'good': 'false', 'fix': 'Set tls_verify_disabled = false and verify it in your own configuration.'}, {'id': 'client-certificate-auth-enabled', 'title': 'Mutual TLS / client certificates are not required', 'severity': 'medium', 'category': 'tls', 'kind': 'eq', 'key': 'client_certificate_auth_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Set client_certificate_auth_enabled = true and verify it in your own configuration.'}, {'id': 'ransomware-readiness-bind-address', 'title': 'Ransomware readiness binds 0.0.0.0 (all interfaces)', 'severity': 'high', 'category': 'network', 'kind': 'contains', 'key': 'ransomware_readiness_bind_address', 'values': ['0.0.0.0'], 'good': '127.0.0.1', 'fix': 'Change ransomware_readiness_bind_address away from 0.0.0.0 (for example: 127.0.0.1).'}, {'id': 'firewall-allowlist', 'title': 'No firewall allowlist in front of the service', 'severity': 'medium', 'category': 'network', 'kind': 'missing', 'key': 'firewall_allowlist', 'values': [], 'good': '10.0.0.0/8', 'fix': 'Define firewall_allowlist (for example: 10.0.0.0/8) and review it regularly.'}, {'id': 'admin-interface-publicly-exposed', 'title': 'Admin/management interface is publicly exposed', 'severity': 'critical', 'category': 'network', 'kind': 'eq', 'key': 'admin_interface_publicly_exposed', 'values': ['true'], 'good': 'false', 'fix': 'Set admin_interface_publicly_exposed = false and verify it in your own configuration.'}, {'id': 'replication-encrypted', 'title': 'Replication/cluster traffic is not encrypted', 'severity': 'high', 'category': 'replication', 'kind': 'eq', 'key': 'replication_encrypted', 'values': ['false'], 'good': 'true', 'fix': 'Set replication_encrypted = true and verify it in your own configuration.'}, {'id': 'replication-authenticated', 'title': 'Replication/cluster traffic is not authenticated', 'severity': 'critical', 'category': 'replication', 'kind': 'eq', 'key': 'replication_authenticated', 'values': ['false'], 'good': 'true', 'fix': 'Set replication_authenticated = true and verify it in your own configuration.'}, {'id': 'encryption-at-rest-enabled', 'title': 'Data is not encrypted at rest', 'severity': 'high', 'category': 'storage', 'kind': 'eq', 'key': 'encryption_at_rest_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Set encryption_at_rest_enabled = true and verify it in your own configuration.'}, {'id': 'backup-schedule', 'title': 'No backup schedule is defined', 'severity': 'medium', 'category': 'backup', 'kind': 'missing', 'key': 'backup_schedule', 'values': [], 'good': 'daily', 'fix': 'Define backup_schedule (for example: daily) and review it regularly.'}, {'id': 'backup-encryption-enabled', 'title': 'Backups are not encrypted', 'severity': 'high', 'category': 'backup', 'kind': 'eq', 'key': 'backup_encryption_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Set backup_encryption_enabled = true and verify it in your own configuration.'}, {'id': 'restore-tested-recently', 'title': 'Backup restore has not been tested recently', 'severity': 'medium', 'category': 'backup', 'kind': 'eq', 'key': 'restore_tested_recently', 'values': ['false'], 'good': 'true', 'fix': 'Set restore_tested_recently = true and verify it in your own configuration.'}, {'id': 'data-directory-permissions', 'title': 'Data directory is world-writable (777)', 'severity': 'high', 'category': 'storage', 'kind': 'contains', 'key': 'data_directory_permissions', 'values': ['777'], 'good': '0750', 'fix': 'Change data_directory_permissions away from 777 (for example: 0750).'}, {'id': 'config-file-permissions', 'title': 'Config file is world-writable (777)', 'severity': 'high', 'category': 'operations', 'kind': 'contains', 'key': 'config_file_permissions', 'values': ['777'], 'good': '0640', 'fix': 'Change config_file_permissions away from 777 (for example: 0640).'}, {'id': 'plaintext-passwords-in-config', 'title': 'Plaintext passwords are stored in config', 'severity': 'high', 'category': 'auth', 'kind': 'eq', 'key': 'plaintext_passwords_in_config', 'values': ['true'], 'good': 'false', 'fix': 'Set plaintext_passwords_in_config = false and verify it in your own configuration.'}, {'id': 'audit-logging-enabled', 'title': 'Audit logging is off', 'severity': 'high', 'category': 'logging', 'kind': 'eq', 'key': 'audit_logging_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Set audit_logging_enabled = true and verify it in your own configuration.'}, {'id': 'failed-login-logging-enabled', 'title': 'Failed logins are not logged', 'severity': 'medium', 'category': 'logging', 'kind': 'eq', 'key': 'failed_login_logging_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Set failed_login_logging_enabled = true and verify it in your own configuration.'}, {'id': 'log-format', 'title': 'Logs are plain text, not JSON', 'severity': 'low', 'category': 'logging', 'kind': 'contains', 'key': 'log_format', 'values': ['plain'], 'good': 'json', 'fix': 'Change log_format away from plain (for example: json).'}, {'id': 'log-rotation-enabled', 'title': 'Log rotation is not configured', 'severity': 'medium', 'category': 'logging', 'kind': 'eq', 'key': 'log_rotation_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Set log_rotation_enabled = true and verify it in your own configuration.'}, {'id': 'debug-mode-enabled', 'title': 'Debug mode is enabled in production', 'severity': 'medium', 'category': 'logging', 'kind': 'eq', 'key': 'debug_mode_enabled', 'values': ['true'], 'good': 'false', 'fix': 'Set debug_mode_enabled = false and verify it in your own configuration.'}, {'id': 'run-as-root', 'title': 'Ransomware readiness runs as root', 'severity': 'high', 'category': 'operations', 'kind': 'eq', 'key': 'run_as_root', 'values': ['true'], 'good': 'false', 'fix': 'Set run_as_root = false and verify it in your own configuration.'}, {'id': 'ransomware-readiness-version-age-days', 'title': 'Ransomware readiness version is over 180 days old', 'severity': 'low', 'category': 'operations', 'kind': 'gt', 'key': 'ransomware_readiness_version_age_days', 'values': ['180'], 'good': '30', 'fix': 'Keep ransomware_readiness_version_age_days at or below 180.'}, {'id': 'config-changes-tested-before-reload', 'title': 'Config changes are not tested before reload', 'severity': 'low', 'category': 'operations', 'kind': 'eq', 'key': 'config_changes_tested_before_reload', 'values': ['false'], 'good': 'true', 'fix': 'Set config_changes_tested_before_reload = true and verify it in your own configuration.'}, {'id': 'alerting-policy', 'title': 'No alerting on auth failures / errors', 'severity': 'medium', 'category': 'monitoring', 'kind': 'missing', 'key': 'alerting_policy', 'values': [], 'good': 'auth-failures', 'fix': 'Define alerting_policy (for example: auth-failures) and review it regularly.'}, {'id': 'max-connections', 'title': 'No maximum connections limit is set', 'severity': 'medium', 'category': 'limits', 'kind': 'missing', 'key': 'max_connections', 'values': [], 'good': '1000', 'fix': 'Define max_connections (for example: 1000) and review it regularly.'}, {'id': 'query-timeout-seconds', 'title': 'No query/request timeout is set', 'severity': 'medium', 'category': 'limits', 'kind': 'missing', 'key': 'query_timeout_seconds', 'values': [], 'good': '60', 'fix': 'Define query_timeout_seconds (for example: 60) and review it regularly.'}, {'id': 'resource-limits-configured', 'title': 'No CPU/memory resource limits per user', 'severity': 'medium', 'category': 'limits', 'kind': 'eq', 'key': 'resource_limits_configured', 'values': ['false'], 'good': 'true', 'fix': 'Set resource_limits_configured = true and verify it in your own configuration.'}, {'id': 'slow-query-logging-enabled', 'title': 'Slow query logging is off', 'severity': 'low', 'category': 'monitoring', 'kind': 'eq', 'key': 'slow_query_logging_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Set slow_query_logging_enabled = true and verify it in your own configuration.'}, {'id': 'metrics-endpoint-publicly-exposed', 'title': 'Metrics endpoint is publicly exposed', 'severity': 'high', 'category': 'monitoring', 'kind': 'eq', 'key': 'metrics_endpoint_publicly_exposed', 'values': ['true'], 'good': 'false', 'fix': 'Set metrics_endpoint_publicly_exposed = false and verify it in your own configuration.'}, {'id': 'secrets-in-environment-plaintext', 'title': 'Secrets are plaintext in environment variables', 'severity': 'high', 'category': 'auth', 'kind': 'eq', 'key': 'secrets_in_environment_plaintext', 'values': ['true'], 'good': 'false', 'fix': 'Set secrets_in_environment_plaintext = false and verify it in your own configuration.'}, {'id': 'network-segmentation-enabled', 'title': 'Service is not network-segmented from apps', 'severity': 'high', 'category': 'network', 'kind': 'eq', 'key': 'network_segmentation_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Set network_segmentation_enabled = true and verify it in your own configuration.'}, {'id': 'mfa-enabled-for-admins', 'title': 'MFA is not enabled for admins', 'severity': 'critical', 'category': 'auth', 'kind': 'eq', 'key': 'mfa_enabled_for_admins', 'values': ['false'], 'good': 'true', 'fix': 'Set mfa_enabled_for_admins = true and verify it in your own configuration.'}, {'id': 'sso-enabled', 'title': 'SSO is not enabled', 'severity': 'medium', 'category': 'auth', 'kind': 'eq', 'key': 'sso_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Set sso_enabled = true and verify it in your own configuration.'}, {'id': 'incident-response-plan-tested', 'title': 'Incident response plan has not been tested', 'severity': 'high', 'category': 'operations', 'kind': 'eq', 'key': 'incident_response_plan_tested', 'values': ['false'], 'good': 'true', 'fix': 'Set incident_response_plan_tested = true and verify it in your own configuration.'}, {'id': 'vulnerability-scanning-schedule', 'title': 'No vulnerability scanning schedule', 'severity': 'medium', 'category': 'monitoring', 'kind': 'missing', 'key': 'vulnerability_scanning_schedule', 'values': [], 'good': 'weekly', 'fix': 'Define vulnerability_scanning_schedule (for example: weekly) and review it regularly.'}, {'id': 'patch-sla-days', 'title': 'Patch SLA is over 30 days', 'severity': 'medium', 'category': 'operations', 'kind': 'gt', 'key': 'patch_sla_days', 'values': ['30'], 'good': '14', 'fix': 'Keep patch_sla_days at or below 30.'}, {'id': 'data-retention-policy-defined', 'title': 'Data retention policy is not defined', 'severity': 'medium', 'category': 'storage', 'kind': 'eq', 'key': 'data_retention_policy_defined', 'values': ['false'], 'good': 'true', 'fix': 'Set data_retention_policy_defined = true and verify it in your own configuration.'}, {'id': 'access-reviews-quarterly', 'title': 'Quarterly access reviews are not done', 'severity': 'high', 'category': 'auth', 'kind': 'eq', 'key': 'access_reviews_quarterly', 'values': ['false'], 'good': 'true', 'fix': 'Set access_reviews_quarterly = true and verify it in your own configuration.'}, {'id': 'security-training-completed', 'title': 'Security training is not completed by staff', 'severity': 'medium', 'category': 'operations', 'kind': 'eq', 'key': 'security_training_completed', 'values': ['false'], 'good': 'true', 'fix': 'Set security_training_completed = true and verify it in your own configuration.'}, {'id': 'supplier-risk-reviewed', 'title': 'Supplier/third-party risk is not reviewed', 'severity': 'medium', 'category': 'operations', 'kind': 'eq', 'key': 'supplier_risk_reviewed', 'values': ['false'], 'good': 'true', 'fix': 'Set supplier_risk_reviewed = true and verify it in your own configuration.'}, {'id': 'board-security-reporting', 'title': 'No regular security reporting to leadership', 'severity': 'low', 'category': 'monitoring', 'kind': 'eq', 'key': 'board_security_reporting', 'values': ['false'], 'good': 'true', 'fix': 'Set board_security_reporting = true and verify it in your own configuration.'}]

def canon(k):
    return k.strip().strip('"').strip("'").lower().replace("-", "_")


def redact(text):
    """Redact secret-looking values from evidence text."""
    if not text:
        return ""
    out = str(text)
    out = re.sub(
        r"(?i)\b([\w-]*(?:password|passwd|private_?key|preshared_?key|secret|"
        r"cookie|token|api_?key|credential|basic_auth)[\w-]*)\s*[=:]\s*\S+",
        r"\1=[REDACTED]", out)
    out = re.sub(r"[A-Za-z0-9+/]{40,}={0,2}", "[REDACTED]", out)
    return " ".join(out.split())[:220]


def parse(text):
    """Parse 'key = value' / 'key: value' / 'key value' lines into a dict."""
    data = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            continue
        line = line.split(" #", 1)[0].split(" ;", 1)[0].strip()
        if "=" in line:
            k, v = line.split("=", 1)
        elif ":" in line and "://" not in line:
            k, v = line.split(":", 1)
        else:
            parts = line.split(None, 1)
            k = parts[0]
            v = parts[1] if len(parts) > 1 else ""
        k = canon(k)
        v = v.strip().strip(",").strip('"').strip("'")
        if k:
            data.setdefault(k, []).append(v)
    return data


def _num(v):
    m = re.search(r"-?\d+(\.\d+)?", str(v).replace(",", ""))
    return float(m.group()) if m else None


def _triggered(rule, data):
    vals = data.get(canon(rule["key"]), [])
    kind = rule["kind"]
    targets = [str(t).lower() for t in rule["values"]]
    if kind == "missing":
        return not vals
    if kind == "missing_or_empty":
        return (not vals) or all(not v.strip() for v in vals)
    if kind == "present":
        return bool(vals)
    if kind == "duplicate":
        return len(vals) > 1
    if not vals:
        return False
    low = [v.lower().strip().strip('"').strip("'") for v in vals]
    if kind == "eq":
        return any(v in targets for v in low)
    if kind == "contains":
        return any(t in v for v in low for t in targets)
    if kind == "notin_contains":
        return not any(t in v for v in low for t in targets)
    if kind in ("lt", "gt"):
        lim = float(targets[0])
        for v in vals:
            n = _num(v)
            if n is None:
                continue
            if kind == "lt" and n < lim:
                return True
            if kind == "gt" and n > lim:
                return True
        return False
    return False


def audit_text(text, name="Audit"):
    """Audit config/posture text and return score, grade and findings."""
    text = text or ""
    data = parse(text)
    findings = []
    for rule in RULES:
        if _triggered(rule, data):
            vals = data.get(canon(rule["key"]), [])
            ev = f"{rule['key']}={vals[0]}" if vals else f"{rule['key']} is missing"
            findings.append({"id": rule["id"], "title": rule["title"],
                             "severity": rule["severity"], "category": rule["category"],
                             "fix": rule["fix"], "evidence": redact(ev)})
    if not text.strip():
        findings.append({"id": "empty-input", "title": "Empty input", "severity": "info",
                         "category": "input",
                         "fix": "Paste a config / answers to audit.", "evidence": ""})
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))
    score = max(0, 100 - sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    cats = {}
    for rule in RULES:
        cats.setdefault(rule["category"], {"total": 0, "failed": 0})
    for rule in RULES:
        cats[rule["category"]]["total"] += 1
    for f in findings:
        if f["category"] in cats:
            cats[f["category"]]["failed"] += 1
    for c in cats.values():
        c["score"] = round(100 * (c["total"] - c["failed"]) / c["total"]) if c["total"] else 100
    return {"name": name or "Audit", "score": score, "grade": grade,
            "findings": findings, "categories": cats,
            "summary": {"keys_found": len(data), "rules_checked": len(RULES),
                        "findings": len(findings)}}
