EXPECTED_CONFIG = {
    80: "http",
    443: "https",
    22: "ssh",
    3389: "rdp"
}

HIGH_RISK_PORTS = {
    21:   {"reason": "FTP transmits credentials in plaintext",         "fix": "Disable FTP. Use SFTP (port 22) instead."},
    23:   {"reason": "Telnet is unencrypted remote access",            "fix": "Disable Telnet. Use SSH instead."},
    135:  {"reason": "Windows RPC can be exploited remotely",          "fix": "Block port 135 on firewall if not required."},
    139:  {"reason": "Net BIOS exposes Windows file sharing",           "fix": "Disable Net BIOS over TCP/IP in adapter settings."},
    445:  {"reason": "SMB port exploited by WannaCry ransomware",    "fix": "Block SMB externally. Apply MS17-010 patch."},
    3000: {"reason": "Dev server exposed &not for production",        "fix": "Restrict to localhost only (127.0.0.1:3000)."},
    3306: {"reason": "MySQL exposed & risk of unauthorized DB access", "fix": "Bind MySQL to 127.0.0.1 in my.cnf. Never expose DB ports."},
    5900: {"reason": "VNC remote desktop & often brute-forced",        "fix": "Disable VNC or restrict by IP with firewall rules."},
    8080: {"reason": "Alternate HTTP port & often misconfigured",      "fix": "Use port 443 with TLS. Disable 8080 if unused."},
}

RISK_SCORES = {"High": 3, "Medium": 2, "Low": 1}

def analyze_findings(scan_results):
    findings = []

    for entry in scan_results:
        port = entry['port']

        if port in EXPECTED_CONFIG:
            status = "Expected - Within Baseline"
            risk = "Low"
            reason = "Port aligns with approved configuration baseline."
            fix = "No action required."
            score = 1
        elif port in HIGH_RISK_PORTS:
            status = "Deviation - Not in Baseline"
            risk = "High"
            reason = HIGH_RISK_PORTS[port]["reason"]
            fix = HIGH_RISK_PORTS[port]["fix"]
            score = 3
        else:
            status = "Deviation - Not in Baseline"
            risk = "Medium"
            reason = "Port not defined in approved configuration baseline."
            fix = "Review if this port/service is business-justified. Close if not."
            score = 2

        findings.append({
            **entry,
            'baseline_status': status,
            'risk_level': risk,
            'risk_score': score,
            'reason': reason,
            'remediation': fix
        })

    return findings


def generate_summary(findings):
    total = len(findings)
    high = sum(1 for f in findings if f['risk_level'] == 'High')
    medium = sum(1 for f in findings if f['risk_level'] == 'Medium')
    low = sum(1 for f in findings if f['risk_level'] == 'Low')
    total_score = sum(f['risk_score'] for f in findings)
    max_score = total * 3
    risk_percent = round((total_score / max_score) * 100) if max_score else 0

    return {
        "total_ports": total,
        "high_risk": high,
        "medium_risk": medium,
        "low_risk": low,
        "total_risk_score": total_score,
        "max_possible_score": max_score,
        "overall_risk_percent": risk_percent,
        "overall_rating": "CRITICAL" if risk_percent >= 70 else "HIGH" if risk_percent >= 50 else "MODERATE" if risk_percent >= 30 else "LOW"
    }