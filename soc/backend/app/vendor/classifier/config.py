"""
Central configuration for the SOC alert TP/FP classifier.
Everything you may want to tune lives here.
"""
from pathlib import Path

ROOT = Path(__file__).parent
DATA_DIR = ROOT / "data"
MODEL_DIR = ROOT / "models"      # created by train_models.py
REPORT_DIR = ROOT / "reports"    # created by train_models.py / predict.py

REAL_ALERTS_XLSX = DATA_DIR / "real_alerts.xlsx"      # your SIEM export
TRAIN_XLSX = DATA_DIR / "synthetic_train.xlsx"        # labelled training data
TEST_XLSX = DATA_DIR / "synthetic_test.xlsx"          # labelled, unseen test data
FEEDBACK_XLSX = DATA_DIR / "analyst_feedback.xlsx"    # SME-confirmed labels (created by feedback.py)

# Extra labelled alert families added to the base synthetic data (created by generate_login_alerts.py).
# Same 'Alerts' sheet layout as TRAIN_XLSX / TEST_XLSX. Missing files are skipped.
EXTRA_TRAIN_XLSX = [DATA_DIR / "login_alerts_train.xlsx"]
EXTRA_TEST_XLSX = [DATA_DIR / "login_alerts_test.xlsx"]

# Raw-alert training: this share of TRAINING rows has ALL playbook enrichment blanked, so the model
# also learns to score an alert that only has the raw SIEM fields + description. 0 = old behaviour.
ENRICH_DROPOUT = 0.40

SEED_TRAIN = 42

# Models to train and compare.
ENABLED_MODELS = ["XGBoost", "RandomForest", "CatBoost"]

# --- speed controls ---------------------------------------------------------------------
CV_FOLDS = 3                   # cross-validation folds (was 5). Lower = faster.
CV_SKIP_MODELS = ["CatBoost"]  # models that skip cross-validation (only the final fit + test run).
                               # Set to [] to cross-validate every model.
CATBOOST_THREADS = None        # None = auto (half of logical cores ~ physical cores).
                               # If training is still slow, try 2 or 4.

# --- triage policy (TP / FP / NEEDS REVIEW + confidence) ----------------------------
THRESH_TP = 0.70          # P(TP) >= this  -> TRUE POSITIVE
THRESH_FP = 0.30          # P(TP) <= this  -> FALSE POSITIVE
                          # in between     -> NEEDS REVIEW

# Guardrail: never auto-close (FALSE POSITIVE) an alert that has no playbook evidence.
# A confident "false alarm" based only on alert type/severity/time is exactly where a
# model can be wrong with no way to justify it, so it goes to a human instead.
NO_AUTO_CLOSE_WITHOUT_EVIDENCE = True

# --- model selection metric ----------------------------------------------------------
# Missing a real attack (false negative) is worse than a wasted investigation,
# so recall on the TP class carries the biggest weight. Weights sum to 1.
METRIC_WEIGHTS = {
    "recall_tp": 0.30,
    "precision_tp": 0.20,
    "roc_auc": 0.20,
    "pr_auc": 0.15,
    "mcc": 0.15,
}

# Tie-break: if TIE_BREAK_MODEL scores within TIE_MARGIN of the top composite score it is used. The three models are
# often separated by <0.01, and the explainability (xai.py) and the shipped reports are built around XGBoost.
# Set TIE_BREAK_MODEL = None to always take the top composite score.
TIE_BREAK_MODEL = "XGBoost"
TIE_MARGIN = 0.005

# --- analyst / SME feedback loop -------------------------------------------------------
FEEDBACK_REPEAT = 5   # each SME-labelled alert counts this many times vs a synthetic one

# --- raw SIEM columns ------------------------------------------------------------------
RAW_COLS = ["alert_id", "timestamp", "product", "alert_category", "title", "severity", "description",
            "affected_user", "affected_device", "source_ip", "tenant_id", "incident_id",
            "mitre_techniques", "investigation_state", "recipient_email", "sender_email_domain",
            "file_name_sha256", "url", "forwarding_target"]

# --- alert catalog (from your SIEM export + SOC playbook) ---------------------------------
CATALOG = {'Impossible travel activity detected': {'key': 'impossible_travel',
                                         'product': 'MICROSOFT_DEFENDER_FOR_IDENTITY',
                                         'category': 'InitialAccess',
                                         'severity': 'High',
                                         'mitre': 'T1078',
                                         'desc': 'Sign-ins were observed from two geographically distant '
                                                 'locations within a time period that makes travel between '
                                                 'them impossible.'},
 'Malware detected and blocked on endpoint': {'key': 'malware_endpoint',
                                              'product': 'MICROSOFT_DEFENDER_FOR_ENDPOINT',
                                              'category': 'Malware',
                                              'severity': 'High',
                                              'mitre': 'T1204.002',
                                              'desc': 'Antimalware engine detected and quarantined a '
                                                      'malicious file on the endpoint.'},
 'Suspicious inbox forwarding rule created': {'key': 'inbox_forwarding',
                                              'product': 'MICROSOFT_DEFENDER_FOR_OFFICE_365',
                                              'category': 'Persistence',
                                              'severity': 'High',
                                              'mitre': 'T1114.003',
                                              'desc': 'A mailbox rule was created that automatically '
                                                      'forwards messages to an external address, consistent '
                                                      'with business email compromise.'},
 'A potentially malicious URL click was detected': {'key': 'url_click',
                                                    'product': 'MICROSOFT_DEFENDER_FOR_OFFICE_365',
                                                    'category': 'InitialAccess',
                                                    'severity': 'High',
                                                    'mitre': 'T1566.002',
                                                    'desc': 'We have detected that one of your users has '
                                                            'recently clicked on a link that was found to be '
                                                            'malicious. -V1.0.0.5'},
 'Malicious file detected in email attachment': {'key': 'email_attachment',
                                                 'product': 'MICROSOFT_DEFENDER_FOR_OFFICE_365',
                                                 'category': 'InitialAccess',
                                                 'severity': 'High',
                                                 'mitre': 'T1566.001',
                                                 'desc': 'An email attachment was identified as malicious by '
                                                         'sandbox detonation analysis.'},
 'Credential Phishing': {'key': 'credential_phishing',
                         'product': 'MICROSOFT_DEFENDER_FOR_OFFICE_365',
                         'category': 'InitialAccess',
                         'severity': 'High',
                         'mitre': 'T1566.002',
                         'desc': 'Fake email with link to fake login page that steals password.'},
 'Email Spoofing': {'key': 'email_spoofing',
                    'product': 'MICROSOFT_DEFENDER_FOR_OFFICE_365',
                    'category': 'InitialAccess',
                    'severity': 'Medium',
                    'mitre': 'T1656',
                    'desc': "Email crafted to appear from someone it isn't (often fails SPF/DKIM/DMARC)."},
 'Calendar / Meeting Invite Phishing': {'key': 'calendar_phishing',
                                        'product': 'MICROSOFT_DEFENDER_FOR_OFFICE_365',
                                        'category': 'InitialAccess',
                                        'severity': 'Medium',
                                        'mitre': 'T1566.002',
                                        'desc': 'Phishing via calendar invite (auto-accepted in some '
                                                'clients) with malicious link or join URL.'},
 'Remote File Inclusion (RFI)': {'key': 'rfi',
                                 'product': 'RAPID7_INSIGHTIDR',
                                 'category': 'InitialAccess',
                                 'severity': 'High',
                                 'mitre': 'T1190',
                                 'desc': 'Attacker makes app load and execute remote file via vulnerable '
                                         'include.'},
 'Open Redirect': {'key': 'open_redirect',
                   'product': 'RAPID7_INSIGHTIDR',
                   'category': 'InitialAccess',
                   'severity': 'Low',
                   'mitre': 'T1204.001',
                   'desc': 'Vulnerable redirect parameter sends users to attacker-controlled URL.'},
 'Click-Jacking / UI Redress': {'key': 'clickjacking',
                                'product': 'RAPID7_INSIGHTIDR',
                                'category': 'InitialAccess',
                                'severity': 'Low',
                                'mitre': 'T1204.001',
                                'desc': 'Attacker overlays transparent iframe so clicks land on attacker '
                                        'target.'},
 'DNS / Subdomain Enumeration': {'key': 'dns_enumeration',
                                 'product': 'RAPID7_INSIGHTIDR',
                                 'category': 'Discovery',
                                 'severity': 'Low',
                                 'mitre': 'T1590.002',
                                 'desc': 'Attacker enumerates DNS records and subdomains to find forgotten '
                                         'or weak assets.'},
 'Database Mass Export': {'key': 'db_mass_export',
                          'product': 'RAPID7_INSIGHTIDR',
                          'category': 'Exfiltration',
                          'severity': 'High',
                          'mitre': 'T1213',
                          'desc': 'Insider runs unusually large query or export from production database.'},
 'Mobile Malware (Android/iOS)': {'key': 'mobile_malware',
                                  'product': 'MICROSOFT_DEFENDER_FOR_ENDPOINT',
                                  'category': 'InitialAccess',
                                  'severity': 'High',
                                  'mitre': 'T1476',
                                  'desc': 'Malicious app installed on mobile device, often via sideload or '
                                          'malicious store.'},
 'Print-Based Exfiltration': {'key': 'print_exfiltration',
                              'product': 'MICROSOFT_PURVIEW_DLP',
                              'category': 'Exfiltration',
                              'severity': 'Low',
                              'mitre': 'T1052.001',
                              'desc': 'Sensitive documents printed for physical exfiltration.'},
 "Quantum 'Harvest Now, Decrypt Later'": {'key': 'quantum_hndl',
                                          'product': 'RAPID7_INSIGHTIDR',
                                          'category': 'Collection',
                                          'severity': 'Low',
                                          'mitre': 'T1040',
                                          'desc': 'Adversary captures encrypted traffic now, intends to '
                                                  'decrypt with future quantum computing.'},
 'Suspicious login detected': {'key': 'suspicious_login',
                               'product': 'RAPID7_INSIGHTIDR',
                               'category': 'Authentication anomaly',
                               'severity': 'High',
                               'mitre': 'T1078',
                               'desc': 'Failed logins, an unusual successful login or other authentication '
                                       'anomaly for an account (the description text carries the detail).'},
 'Service Account Token Abuse (K8s/Cloud)': {'key': 'svc_token_abuse',
                                             'product': 'MICROSOFT_DEFENDER_FOR_CLOUD',
                                             'category': 'CredentialAccess',
                                             'severity': 'High',
                                             'mitre': 'T1552.005',
                                             'desc': 'Attacker steals service account JWT or token from '
                                                     'pod/instance metadata for lateral use.'}}

# --- playbook enrichment fields (what an analyst collects) ---------------------------------
BINARY_ENRICH = [
    "ip_is_anonymizer", "ip_seen_before_for_user", "new_location_for_user",
    "post_activity_suspicious", "user_travels_for_work", "forwarding_external_unknown",
    "forwarding_deletes_original", "forwarding_keyword_targeted", "sender_first_time",
    "sender_mismatch_return_path", "zap_quarantined_before_click", "file_signed_trusted",
    "executed_or_opened", "followon_activity", "c2_traffic_observed", "exploit_confirmed",
    "asset_exploitable", "sensitive_data_involved", "user_departing",
    "lateral_movement_observed", "broad_permissions", "campaign_linked",
]
NUMERIC_ENRICH = [
    "ip_reputation_score", "email_auth_fail_count", "sender_domain_age_days",
    "block_delay_seconds", "prior_similar_alerts_30d", "recipients_count",
    "activity_volume_zscore",
]
CATEGORICAL_ENRICH = ["sandbox_verdict", "file_hash_reputation"]
ENRICH_COLS = BINARY_ENRICH + NUMERIC_ENRICH + CATEGORICAL_ENRICH

USER_ROLES = ["standard", "finance", "hr", "executive", "privileged_admin", "service_account"]

RISKY_EXT = {"exe", "dll", "scr", "bat", "cmd", "ps1", "vbs", "js", "jar", "msi", "iso",
             "docm", "xlsm", "pptm", "apk", "ipa", "zip", "lnk"}
SUSPICIOUS_URL_WORDS = ["verify", "secure", "login", "auth", "payload", "evil",
                        "claim", "reward", "update", "invoice", "track"]

# --- playbook knowledge used to EXPLAIN a verdict and to CHECK explanations ----------------
# signal -> (direction, plain-English phrase used in the reasoning text)
#   direction "tp": presence of the signal points to a real incident
#   direction "fp": presence of the signal points to a false alarm
SIGNAL_TEXT = {
    "ip_is_anonymizer": ("tp", "the source IP is a Tor/anonymizing proxy"),
    "ip_seen_before_for_user": ("fp", "the IP was used by this user before"),
    "new_location_for_user": ("tp", "the location is new for this user"),
    "post_activity_suspicious": ("tp", "suspicious activity followed the alert"),
    "user_travels_for_work": ("fp", "the user travels for work"),
    "forwarding_external_unknown": ("tp", "mail is forwarded to an unknown external address"),
    "forwarding_deletes_original": ("tp", "the forwarding rule deletes the original message"),
    "forwarding_keyword_targeted": ("tp", "the forwarding rule targets finance keywords"),
    "sender_first_time": ("tp", "the sender is a first-time sender"),
    "sender_mismatch_return_path": ("tp", "the sender and return path do not match"),
    "zap_quarantined_before_click": ("fp", "the message was quarantined before the click"),
    "file_signed_trusted": ("fp", "the file is signed by a trusted publisher"),
    "executed_or_opened": ("tp", "the file or link was executed or opened"),
    "followon_activity": ("tp", "follow-on activity was observed after the alert"),
    "c2_traffic_observed": ("tp", "command-and-control style traffic was observed"),
    "exploit_confirmed": ("tp", "exploitation was confirmed"),
    "asset_exploitable": ("tp", "the asset is genuinely exploitable"),
    "sensitive_data_involved": ("tp", "sensitive data is involved"),
    "user_departing": ("tp", "the user is leaving the organisation"),
    "lateral_movement_observed": ("tp", "lateral movement was observed"),
    "broad_permissions": ("tp", "broad permissions are involved"),
    "campaign_linked": ("tp", "the alert is linked to a wider campaign"),
}
# numeric signal -> (operator, threshold, direction, phrase with {v} placeholder)
NUMERIC_TEXT = {
    "ip_reputation_score": (">=", 60, "tp", "the IP reputation risk score is {v}"),
    "email_auth_fail_count": (">=", 2, "tp", "{v} of the SPF/DKIM/DMARC checks failed"),
    "sender_domain_age_days": ("<", 30, "tp", "the sender domain is only {v} days old"),
    "block_delay_seconds": (">=", 30, "tp", "the file was blocked {v} seconds after it dropped"),
    "prior_similar_alerts_30d": (">=", 3, "tp", "{v} similar alerts occurred in the last 30 days"),
    "recipients_count": (">=", 10, "tp", "the message reached {v} recipients"),
    "activity_volume_zscore": (">=", 3, "tp", "the activity volume is {v} standard deviations above normal"),
}
CATEGORICAL_TEXT = {
    ("sandbox_verdict", "malicious"): ("tp", "the sandbox verdict is malicious"),
    ("sandbox_verdict", "suspicious"): ("tp", "the sandbox verdict is suspicious"),
    ("sandbox_verdict", "clean"): ("fp", "the sandbox verdict is clean"),
    ("file_hash_reputation", "known_bad"): ("tp", "the file hash is known bad"),
    ("file_hash_reputation", "known_good"): ("fp", "the file hash is known good"),
}