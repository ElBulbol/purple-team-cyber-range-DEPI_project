#!/usr/bin/env python3
"""Add MITRE ATT&CK mappings to the existing Kibana detection rules.

Dry run by default: prints what it would change. Add --apply to write.

Environment variables:
  KIBANA_URL  default http://localhost:5601   (use https://... if Kibana has TLS)
  KB_USER     default elastic
  KB_PASS     required

Examples:
  export KB_PASS='your-elastic-password'
  python3 fix_attack_mapping.py            # dry run
  python3 fix_attack_mapping.py --apply    # write the mappings
  python3 fix_attack_mapping.py --apply --insecure   # self-signed HTTPS
"""
import argparse
import base64
import json
import os
import ssl
import sys
import urllib.error
import urllib.request

TACTICS = {
    "TA0001": "Initial Access",
    "TA0002": "Execution",
    "TA0003": "Persistence",
    "TA0005": "Defense Evasion",
    "TA0006": "Credential Access",
    "TA0007": "Discovery",
    "TA0011": "Command and Control",
    "TA0043": "Reconnaissance",
}

TECHNIQUES = {
    "T1071": "Application Layer Protocol",
    "T1059": "Command and Scripting Interpreter",
    "T1059.004": "Unix Shell",
    "T1078": "Valid Accounts",
    "T1078.002": "Domain Accounts",
    "T1110": "Brute Force",
    "T1110.001": "Password Guessing",
    "T1110.003": "Password Spraying",
    "T1558": "Steal or Forge Kerberos Tickets",
    "T1558.003": "Kerberoasting",
    "T1098": "Account Manipulation",
    "T1136": "Create Account",
    "T1136.002": "Domain Account",
    "T1046": "Network Service Discovery",
    "T1105": "Ingress Tool Transfer",
    "T1090": "Proxy",
    "T1572": "Protocol Tunneling",
    "T1595": "Active Scanning",
    "T1595.003": "Wordlist Scanning",
    "T1070": "Indicator Removal",
    "T1070.001": "Clear Windows Event Logs",
    "T1543": "Create or Modify System Process",
    "T1543.003": "Windows Service",
}

# rule name -> [(tactic, technique, subtechnique or None), ...]
# The generic "IPS alert (Suricata)" rule is left unmapped on purpose:
# the technique depends on the individual signature.
MAP = {
    "FIREWALL - Honeypot host tried to reach something new": [("TA0011", "T1071", None)],
    "HONEYPOT - Attacker running commands in fake shell": [("TA0002", "T1059", "T1059.004")],
    "HONEYPOT - Attacker logged into Cowrie": [("TA0001", "T1078", None), ("TA0006", "T1110", None)],
    "HONEYPOT HOST - Failed logins on real admin SSH (2200)": [("TA0006", "T1110", "T1110.001")],
    "HONEYTOKEN - Fake account used in AD": [("TA0001", "T1078", "T1078.002")],
    "DC01 - Failed SSH logons (no source IP)": [("TA0006", "T1110", None)],
    "DC01 - Failed logons from one IP (brute force)": [("TA0006", "T1110", None)],
    "DC01 - Kerberoasting (RC4 service ticket request)": [("TA0006", "T1558", "T1558.003")],
    "DC01 - Member added to a security group": [("TA0003", "T1098", None)],
    "DC01 - New user account created": [("TA0003", "T1136", "T1136.002")],
    "DC01 - Password spraying (many usernames from one IP)": [("TA0006", "T1110", "T1110.003")],
    "Firewall - Port scan (one IP, many destination ports)": [("TA0007", "T1046", None)],
    "HONEYPOT - Downloader or payload command typed": [("TA0011", "T1105", None)],
    "HONEYPOT - Malware or file download attempted": [("TA0011", "T1105", None)],
    "HONEYPOT - SSH password guessing": [("TA0006", "T1110", "T1110.001")],
    "Web Target - one IP requesting many different URLs (scanner)": [("TA0043", "T1595", "T1595.003")],
    "Windows - Event log cleared": [("TA0005", "T1070", "T1070.001")],
    "Windows - New service installed": [("TA0003", "T1543", "T1543.003")],
    "HONEYPOT - Attacker using the honeypot as a proxy (SSH tunnel)": [("TA0011", "T1090", None), ("TA0011", "T1572", None)],
    "Web Target - nginx 404 flood (scanner)": [("TA0043", "T1595", "T1595.003")],
}


def build_threat(entries):
    by_tactic = {}
    for tactic, tech, sub in entries:
        by_tactic.setdefault(tactic, []).append((tech, sub))
    threat = []
    for tactic, items in by_tactic.items():
        techniques = []
        for tech, sub in items:
            t = {
                "id": tech,
                "name": TECHNIQUES[tech],
                "reference": f"https://attack.mitre.org/techniques/{tech}/",
                "subtechnique": [],
            }
            if sub:
                t["subtechnique"].append({
                    "id": sub,
                    "name": TECHNIQUES[sub],
                    "reference": f"https://attack.mitre.org/techniques/{tech}/{sub.split('.')[1]}/",
                })
            techniques.append(t)
        threat.append({
            "framework": "MITRE ATT&CK",
            "tactic": {
                "id": tactic,
                "name": TACTICS[tactic],
                "reference": f"https://attack.mitre.org/tactics/{tactic}/",
            },
            "technique": techniques,
        })
    return threat


def short(entries):
    return ", ".join(sub or tech for _, tech, sub in entries)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true", help="write changes (default is dry run)")
    ap.add_argument("--insecure", action="store_true", help="skip TLS certificate verification")
    ap.add_argument("--dump", metavar="FILE", help="also save all rules (name, query, index, interval, threat...) to FILE as JSON")
    args = ap.parse_args()

    base = os.environ.get("KIBANA_URL", "http://localhost:5601").rstrip("/")
    user = os.environ.get("KB_USER", "elastic")
    password = os.environ.get("KB_PASS")
    if not password:
        sys.exit("Set KB_PASS first:  export KB_PASS='your-elastic-password'")

    ctx = ssl.create_default_context()
    if args.insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    token = base64.b64encode(f"{user}:{password}".encode()).decode()

    def call(method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(base + path, data=data, method=method)
        req.add_header("kbn-xsrf", "true")
        req.add_header("Content-Type", "application/json")
        req.add_header("Authorization", f"Basic {token}")
        try:
            with urllib.request.urlopen(req, context=ctx) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as e:
            msg = e.read().decode(errors="replace")[:500]
            hint = ""
            if "_find" in path:
                hint = ("\nThe rules list call failed. Fallback: Security > Rules > select all > "
                        "Export, and send me the .ndjson so I can build an import file.")
            sys.exit(f"HTTP {e.code} on {method} {path}\n{msg}{hint}")
        except urllib.error.URLError as e:
            sys.exit(f"Cannot reach {base}: {e.reason}\nCheck KIBANA_URL (http vs https) and use --insecure for self-signed certs.")

    rules, page = [], 1
    while True:
        res = call("GET", f"/api/detection_engine/rules/_find?per_page=100&page={page}")
        rules.extend(res.get("data", []))
        if len(rules) >= res.get("total", 0) or not res.get("data"):
            break
        page += 1

    if args.dump:
        with open(args.dump, "w") as f:
            json.dump(rules, f, indent=2)
        print(f"Saved {len(rules)} rules to {args.dump}")

    print(f"Found {len(rules)} rules in Kibana. Mode: {'APPLY' if args.apply else 'DRY RUN'}\n")
    seen = set()
    for rule in rules:
        name = rule.get("name")
        entries = MAP.get(name)
        if not entries:
            has = "has mapping" if rule.get("threat") else "no mapping"
            print(f"  [skip]  {name}  ({has}, not in MAP)")
            continue
        seen.add(name)
        threat = build_threat(entries)
        if args.apply:
            call("PATCH", "/api/detection_engine/rules", {"id": rule["id"], "threat": threat})
            print(f"  [set]   {name}  ->  {short(entries)}")
        else:
            print(f"  [would] {name}  ->  {short(entries)}")

    missing = [n for n in MAP if n not in seen]
    if missing:
        print("\nNames in MAP that were NOT found in Kibana (renamed or deleted?):")
        for n in missing:
            print(f"  - {n}")
    if not args.apply:
        print("\nDry run only. Re-run with --apply to write.")


if __name__ == "__main__":
    main()
