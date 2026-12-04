# Identity Attacks (PtH / PtT / Skeleton Key / Group Add)

**ID:** PB-ID-THEFT

**Applies to:** Pass-the-Hash, Pass-the-Ticket, Skeleton Key Attack, Group Membership Modification (Privilege Add), Mailbox Takeover / Account Compromise

## Reasoning
Credential theft techniques enable silent privilege use; invalidate credentials and audit privileged changes quickly.

## Steps

1. Disable or reset the implicated identity; revoke tickets/sessions
2. Isolate involved endpoints if hash/ticket theft originated there
3. Audit privileged group changes and undo unauthorized adds
4. Review DC/identity logs for further ticket anomalies
5. Credential reset for high-risk accounts if domain-level suspected
6. Escalate to identity/IR lead for confirmed domain compromise patterns