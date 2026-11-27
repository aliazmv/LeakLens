from pathlib import Path
from leaklens.scanner import Scanner, ScanOptions
from leaklens.models import ExposureStatus

# Use test-repo as target
repo_path = Path('test-repo')

# 1. Scan all branches (default)
print("=== Scanning all branches ===")
scanner_all = Scanner()
result_all = scanner_all.scan(str(repo_path))
print(f"Total findings: {len(result_all.findings)}")
for f in result_all.findings[:3]:
    print(f"  {f.severity.value.upper()} Risk: {f.risk_score} | Branch: {f.branches}")

# 2. Scan only main branch
print("\n=== Scanning only main branch ===")
scanner_main = Scanner(options=ScanOptions(branches=["main"]))
result_main = scanner_main.scan(str(repo_path))
print(f"Total findings: {len(result_main.findings)}")
for f in result_main.findings[:3]:
    print(f"  {f.severity.value.upper()} Risk: {f.risk_score} | Branch: {f.branches}")

# 3. Scan only feature/payments-v2 branch
print("\n=== Scanning only feature/payments-v2 branch ===")
scanner_feat = Scanner(options=ScanOptions(branches=["feature/payments-v2"]))
result_feat = scanner_feat.scan(str(repo_path))
print(f"Total findings: {len(result_feat.findings)}")
for f in result_feat.findings[:3]:
    print(f"  {f.severity.value.upper()} Risk: {f.risk_score} | Branch: {f.branches}")
