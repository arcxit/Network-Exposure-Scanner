from scanner import scan_network
from analyzer import analyze_findings, generate_summary
from report import export_csv, export_html
from logger import setup_logger, log

TARGET = "10.228.238.239"   


log_file = setup_logger()
log(f"Audit initiated for target: {TARGET}")

# Step 1: Scan
scan_results = scan_network(TARGET)
log(f"Scan complete. Open ports found: {len(scan_results)}")

# Step 2: Analyze
findings = analyze_findings(scan_results)
log("Risk analysis and baseline comparison complete.")

# Step 3: Summary
summary = generate_summary(findings)
log(f"Overall Risk Rating: {summary['overall_rating']} ({summary['overall_risk_percent']}%)")

# Step 4: Export
export_csv(findings)
export_html(findings, summary, TARGET)
log("Reports exported. Audit session complete.")

# Step 5: Console Summary
print("\n" + "="*50)
print("        AUDIT EXECUTIVE SUMMARY")
print("="*50)
print(f"  Target Scanned     : {TARGET}")
print(f"  Total Open Ports   : {summary['total_ports']}")
print(f"  High Risk Findings : {summary['high_risk']}")
print(f"  Medium Risk        : {summary['medium_risk']}")
print(f"  Low / Expected     : {summary['low_risk']}")
print(f"  Overall Risk Score : {summary['overall_risk_percent']}%")
print(f"  Risk Rating        : {summary['overall_rating']}")
print(f"  Log File           : {log_file}")
print("="*50)