# Web Application Attacks (SQLi / XSS / SSRF / LFI / RFI)

**ID:** PB-WEB

**Applies to:** SQL Injection (SQLi), Cross-Site Scripting (XSS), Server-Side Request Forgery (SSRF), Path Traversal / LFI, Remote File Inclusion (RFI), Open Redirect

## Reasoning
WAF alerts need verification of success vs probe; containment is IP/app control and fixing the vulnerable input.

## Steps

1. Confirm request patterns and targeted URL/parameters from WAF logs
2. Block attacking IP/ASN at WAF/firewall if still active
3. Assess whether exploitation succeeded (data access, file read, SSRF reachability)
4. Patch or virtual-patch the vulnerable parameter/app
5. Rotate secrets if exposure is suspected
6. Monitor for repeat probes; file app-sec ticket