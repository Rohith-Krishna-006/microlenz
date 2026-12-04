# VPN Compromise / Session Hijacking

**ID:** PB-VPN-SESSION

**Applies to:** VPN Compromise, Session Hijacking / Cookie Theft

## Reasoning
Compromised VPN or stolen session cookies grant internal access without a new password prompt; kill sessions first.

## Steps

1. Terminate active VPN/session tokens for the user
2. Reset credentials and require re-authentication with MFA
3. Review source IP/geo and device posture for the session
4. Check for follow-on access to internal apps
5. Block suspicious source IPs if external
6. Confirm with user whether activity was legitimate