export const AFFECTED_ENTITIES = {
  "INC-1042": [
    {
      k: "Account",
      n: "j.mehta",
      f: [
        ["Username", "j.mehta"],
        ["Display name", "Jai Mehta"],
        ["UPN / email", "j.mehta@vertex-logistics.example"],
        ["Department", "Finance"],
        ["Account type", "Standard user"],
        ["MFA", "Registered (SMS)"],
        ["Last password change", "42 days ago"],
        ["Sign-in result", "27 failures, then 1 success"],
      ],
    },
    {
      k: "Device",
      n: "WS-FIN-014",
      f: [
        ["Hostname", "WS-FIN-014"],
        ["Operating system", "Windows 11 Enterprise 23H2"],
        ["Internal IP", "10.20.14.36"],
        ["Primary user", "j.mehta"],
        ["EDR status", "Healthy, no detections"],
      ],
    },
    {
      k: "Network",
      n: "185.220.101.47",
      f: [
        ["Source IP", "185.220.101.47"],
        ["Location", "Frankfurt, DE"],
        ["ASN", "AS205100 (hosting provider)"],
        ["Reputation", "Listed on threat feed (Tor exit node)"],
        ["First seen", "Today 08:58"],
      ],
    },
  ],
  "INC-1041": [
    {
      k: "Server",
      n: "SRV-APP-07",
      f: [
        ["Hostname", "SRV-APP-07"],
        ["Role", "Payments service application server"],
        ["Operating system", "Ubuntu 22.04 LTS"],
        ["Internal IP", "10.40.7.12"],
        ["Owner", "Payments platform team"],
        ["Criticality", "Tier 1"],
      ],
    },
    {
      k: "Service account",
      n: "svc-payments",
      f: [
        ["Username", "svc-payments"],
        ["Account type", "Service account"],
        ["Privileges", "Local admin on SRV-APP-07"],
        ["Interactive logon", "Not permitted"],
      ],
    },
    {
      k: "Network",
      n: "185.220.101.47:443",
      f: [
        ["Destination IP", "185.220.101.47"],
        ["Port / protocol", "443 / TLS"],
        ["Connections", "96 over 3 h, every ~2 min"],
        ["Data sent", "4.2 MB"],
        ["Reputation", "Flagged C2 infrastructure"],
      ],
    },
  ],
  "INC-1040": [
    {
      k: "Account",
      n: "r.dsouza",
      f: [
        ["Username", "r.dsouza"],
        ["Display name", "Rhea D'Souza"],
        ["UPN / email", "r.dsouza@meridian-health.example"],
        ["Department", "Radiology"],
        ["Account type", "Standard user"],
        ["MFA", "Registered (Authenticator app)"],
      ],
    },
    {
      k: "Device",
      n: "WS-RAD-022",
      f: [
        ["Hostname", "WS-RAD-022"],
        ["Operating system", "Windows 10 Enterprise 22H2"],
        ["Internal IP", "10.60.22.41"],
        ["Process", "powershell.exe -enc (parent: winword.exe)"],
        ["EDR status", "Incident raised, not blocked"],
      ],
    },
  ],
  "INC-1036": [
    {
      k: "Account",
      n: "a.kapoor",
      f: [
        ["Username", "a.kapoor"],
        ["Display name", "Arjun Kapoor"],
        ["UPN / email", "a.kapoor@vertex-logistics.example"],
        ["Department", "Operations"],
        ["Account type", "Standard user"],
        ["Employment status", "Notice period (leaving 15 Dec)"],
      ],
    },
    {
      k: "Device",
      n: "LT-OPS-108",
      f: [
        ["Hostname", "LT-OPS-108"],
        ["Operating system", "Windows 11 Enterprise"],
        ["Internal IP", "10.20.8.108"],
        ["USB storage", "Not detected"],
      ],
    },
    {
      k: "Data",
      n: "SharePoint: Ops-Contracts",
      f: [
        ["Location", "SharePoint site Ops-Contracts"],
        ["Volume", "14 GB, 3,412 files"],
        ["Time", "01:12 to 04:40 local"],
        ["Destination", "OneDrive sync client on LT-OPS-108"],
      ],
    },
  ],
  "INC-1039": [
    {
      k: "Account",
      n: "adm-pkumar",
      f: [
        ["Username", "adm-pkumar"],
        ["Display name", "Pradeep Kumar (admin)"],
        ["UPN / email", "adm-pkumar@vertex-logistics.example"],
        ["Department", "IT Infrastructure"],
        ["Account type", "Privileged admin"],
        ["MFA", "Registered (FIDO2 key)"],
        ["Activity", "Group membership change at 23:41"],
      ],
    },
    {
      k: "Device",
      n: "JMP-ADM-02",
      f: [
        ["Hostname", "JMP-ADM-02"],
        ["Role", "Admin jump server"],
        ["Internal IP", "10.20.1.22"],
      ],
    },
  ],
  "INC-1033": [
    {
      k: "Service",
      n: "VPN gateway",
      f: [
        ["Hostname", "VPN-GW-01"],
        ["Product", "GlobalProtect"],
        ["Public IP", "203.0.113.10"],
      ],
    },
    {
      k: "Account",
      n: "t.nair",
      f: [
        ["Username", "t.nair"],
        ["Display name", "Tara Nair"],
        ["UPN / email", "t.nair@vertex-logistics.example"],
        ["Department", "Sales"],
        ["Session", "VPN session 41 min"],
      ],
    },
    {
      k: "Network",
      n: "45.142.212.61",
      f: [
        ["Source IP", "45.142.212.61"],
        ["Location", "Bucharest, RO"],
        ["Reputation", "Listed on threat feed (scanning)"],
      ],
    },
  ],
};
