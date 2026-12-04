# Lateral Movement via RDP

**ID:** PB-LM-RDP

**Applies to:** Lateral Movement via RDP, Lateral Movement via SMB

## Reasoning
Interactive RDP to many hosts in a short window is high-risk lateral movement; rapid containment limits blast radius.

## Steps

1. Confirm RDP/SMB source and destination hosts from the alert
2. Isolate source host from the network (containment)
3. Disable or reset the implicated account; revoke active sessions
4. Collect authentication and process logs from source and targets
5. Hunt for further lateral movement and persistence
6. Document findings and escalate if confirmed compromise