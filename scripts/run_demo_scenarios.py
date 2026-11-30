#!/usr/bin/env python3
"""
Cross-platform execution script for CallTrace-C controlled fault scenarios.
"""

import sys
import subprocess
from pathlib import Path

def main():
    repo_root = Path(__file__).resolve().parent.parent
    reports_dir = repo_root / "demo" / "sample_reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    scenarios = [
        "normal",
        "nested",
        "timeout",
        "leak",
        "alloc_fail",
        "double_free",
        "bounds",
        "threads",
        "combined"
    ]

    print("==============================================")
    print("Running CallTrace-C Controlled Fault Scenarios")
    print("==============================================")

    # Check WSL demo executable
    cmd_prefix = ["wsl", "-d", "ConfluenceLinux", "-e", "/bin/bash", "-c"]
    
    for sc in scenarios:
        out_trace = reports_dir / f"trace_{sc}.jsonl"
        if out_trace.exists():
            out_trace.unlink()
        
        wsl_out = f"/mnt/d/Downloads/Confluence/demo/sample_reports/trace_{sc}.jsonl"
        exec_cmd = f"/mnt/d/Downloads/Confluence/build/demo/sample_c_app/demo_app --scenario {sc} --output {wsl_out}"
        
        print(f"Executing scenario: {sc:<15} ... ", end="", flush=True)
        res = subprocess.run(cmd_prefix + [exec_cmd], capture_output=True, text=True)
        if res.returncode != 0:
            print(f"FAILED (code {res.returncode}): {res.stderr}")
            sys.exit(1)
        
        if out_trace.exists():
            with open(out_trace, "r", encoding="utf-8") as f:
                lines = sum(1 for _ in f)
            print(f"OK ({lines} events -> {out_trace.name})")
        else:
            print("OK (completed)")

    print("==============================================")
    print(f"All scenarios completed. Diagnostic reports in: {reports_dir}")

if __name__ == "__main__":
    main()
