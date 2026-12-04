# Malware / C2 / Fileless / Wiper / Macro

**ID:** PB-MAL-C2

**Applies to:** Beaconing / C2 Communication, Fileless Malware (In-Memory), Wiper Malware, Macro Malware (Office Documents), Cryptominer, Process Injection, Encryption Stage Detection

## Reasoning
Active malware or C2 requires host isolation first to stop spread and further command execution.

## Steps

1. Isolate the affected endpoint(s) immediately
2. Capture memory/disk evidence before major cleanup if severity warrants
3. Identify parent process, payload path, and network destinations
4. Block C2 domains/IPs; remove persistence mechanisms
5. Full AV/EDR scan and credential hygiene on the host
6. Scope enterprise for same IOC; escalate for ransomware/wiper patterns