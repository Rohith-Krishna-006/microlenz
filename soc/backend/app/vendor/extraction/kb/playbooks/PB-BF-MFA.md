# Brute Force / Password Spray / MFA Fatigue

**ID:** PB-BF-MFA

**Applies to:** Brute Force, Password Spraying, MFA Fatigue / Push Bombing

## Reasoning
Repeated auth failures or MFA push bombing indicate credential attack; block source and protect accounts before takeover.

## Steps

1. Identify target accounts and source IPs from the alert
2. Block or throttle offending IPs at identity/firewall controls
3. Enforce or verify MFA; review fatigue-prone push configurations
4. Reset credentials for accounts with successful or likely compromise
5. Check sign-in logs for successful access after failures
6. Tune detection thresholds if recurring noise from IT tools