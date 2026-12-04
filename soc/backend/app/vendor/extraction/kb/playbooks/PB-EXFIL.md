# Data Exfiltration (Mailbox Forward / Mass Download)

**ID:** PB-EXFIL

**Applies to:** Mailbox Auto-Forward Exfiltration, Mass File Download (SharePoint/OneDrive), Email-Based Exfiltration

## Reasoning
Forwarding rules and mass download often indicate account abuse; cut egress and assess data impact.

## Steps

1. Disable suspicious inbox rules and external forwarding
2. Revoke user sessions and reset password
3. Identify volume and sensitivity of data accessed or sent
4. Block external sharing targets if still active
5. Notify data owner / DLP process if sensitive content involved
6. Retain mailbox and audit logs for investigation