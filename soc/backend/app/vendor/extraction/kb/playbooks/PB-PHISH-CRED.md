# Credential / AiTM / OAuth / Calendar Phishing

**ID:** PB-PHISH-CRED

**Applies to:** Credential Phishing, Adversary-in-the-Middle (AiTM) Phishing, OAuth Consent Phishing, Calendar / Meeting Invite Phishing, Spear Phishing, Email Spoofing

## Reasoning
Credential and AiTM phishing lead to account takeover; stop delivery, reset credentials, and check for post-phish access.

## Steps

1. Quarantine or delete malicious messages across mailboxes
2. Block sender domain/URL at email gateway and DNS if needed
3. Identify users who clicked or submitted credentials
4. Force password reset and revoke sessions/tokens for affected users
5. Review M365/Azure sign-in logs for suspicious follow-on access
6. User awareness note; close or escalate based on impact