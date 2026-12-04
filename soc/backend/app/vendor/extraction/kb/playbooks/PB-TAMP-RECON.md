# Tampering / Defense Evasion / Recon

**ID:** PB-TAMP-RECON

**Applies to:** Log Clearing / Tampering, AV/EDR Tampering, Shadow Copy Deletion (VSSAdmin), Port Scanning / Network Reconnaissance, UAC Bypass

## Reasoning
Log/AV tampering and VSS deletion often precede ransomware; recon may be IT or attacker—context decides urgency.

## Steps

1. Treat defense-evasion signals as high priority; isolate host if confirmed
2. Verify EDR/AV health and re-deploy agent if tampered
3. Preserve remaining logs; note what was cleared
4. For port scans: identify source, block if external, baseline if internal IT
5. Hunt for preceding access and following payload activity
6. Escalate if shadow copy deletion coincides with encryption alerts