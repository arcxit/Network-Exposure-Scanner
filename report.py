import csv
from datetime import datetime

def export_csv(findings, filename=None):
    if not filename:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"network_audit_report.csv"

    fieldnames = [
        'host', 'port', 'protocol', 'state', 'service', 'version',
        'baseline_status', 'risk_level', 'risk_score', 'reason', 'remediation'
    ]

    with open(filename, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(findings)

    print(f"[+] CSV report saved: {filename}")
    return filename


def export_html(findings, summary, target, filename=None):
    if not filename:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"network_audit_report.html"

    risk_color = {"High": "#e74c3c", "Medium": "#f39c12", "Low": "#27ae60"}
    rating_color = {"CRITICAL": "#c0392b", "HIGH": "#e74c3c", "MODERATE": "#f39c12", "LOW": "#27ae60"}

    rows = ""
    for f in findings:
        color = risk_color.get(f['risk_level'], "#999")
        rows += f"""
        <tr>
            <td>{f['host']}</td>
            <td><b>{f['port']}</b></td>
            <td>{f['service']}</td>
            <td>{f['state']}</td>
            <td>{f['baseline_status']}</td>
            <td style="color:{color}; font-weight:bold">{f['risk_level']}</td>
            <td>{f['reason']}</td>
            <td>{f['remediation']}</td>
        </tr>"""

    rating = summary['overall_rating']
    rcolor = rating_color.get(rating, "#999")
    scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    html = f"""<!DOCTYPE html>
<html>
<head>
<title>Network Audit Report</title>
<style>
  body {{ font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }}
  h1 {{ color: #2c3e50; }}
  .summary {{ background: white; padding: 20px; border-radius: 8px; margin-bottom: 30px;
              display: flex; gap: 20px; flex-wrap: wrap; box-shadow: 0 2px 6px rgba(0,0,0,0.1); }}
  .card {{ padding: 15px 25px; border-radius: 8px; text-align: center; color: white; min-width: 120px; }}
  .card h2 {{ margin: 0; font-size: 2em; }}
  .card p {{ margin: 5px 0 0; font-size: 0.85em; }}
  table {{ width: 100%; border-collapse: collapse; background: white;
           border-radius: 8px; overflow: hidden; box-shadow: 0 2px 6px rgba(0,0,0,0.1); }}
  th {{ background: #2c3e50; color: white; padding: 12px; text-align: left; }}
  td {{ padding: 10px 12px; border-bottom: 1px solid #eee; font-size: 0.9em; }}
  tr:hover {{ background: #f9f9f9; }}
  .footer {{ margin-top: 20px; color: #888; font-size: 0.8em; }}
</style>
</head>
<body>
<h1> Network Configuration & Exposures </h1>
<p><b>Target:</b> {target} &nbsp;|&nbsp; <b>Scan Time:</b> {scan_time}</p>

<div class="summary">
  <div class="card" style="background:{rcolor}">
    <h2>{rating}</h2><p>Overall Risk Rating</p>
  </div>
  <div class="card" style="background:#2c3e50">
    <h2>{summary['total_ports']}</h2><p>Open Ports Found</p>
  </div>
  <div class="card" style="background:#e74c3c">
    <h2>{summary['high_risk']}</h2><p>High Risk</p>
  </div>
  <div class="card" style="background:#f39c12">
    <h2>{summary['medium_risk']}</h2><p>Medium Risk</p>
  </div>
  <div class="card" style="background:#27ae60">
    <h2>{summary['low_risk']}</h2><p>Low / Expected</p>
  </div>
  <div class="card" style="background:#8e44ad">
    <h2>{summary['overall_risk_percent']}%</h2><p>Risk Score</p>
  </div>
</div>

<table>
  <tr>
    <th>Host</th><th>Port</th><th>Service</th><th>State</th>
    <th>Baseline Status</th><th>Risk Level</th><th>Reason</th><th>Remediation</th>
  </tr>
  {rows}
</table>

</body>
</html>"""

    with open(filename, 'w') as f:
        f.write(html)

    print(f"[+] HTML report saved: {filename}")
    return filename