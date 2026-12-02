"""Command-line entry point for an authorized local SecureOps scan."""
import argparse
import json
import os
from pathlib import Path

from agent.engine import SecureOpsAgentEngine
from shared.database.db import Database
from shared.schemas.agent import AgentMode
from tools.security_validator import validate_safe_path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, help="Authorized local Git repository")
    parser.add_argument("--target", default=".", help="Repository-relative scan target")
    parser.add_argument("--mode", choices=["READ_ONLY", "APPROVAL_GATED"], default="READ_ONLY")
    parser.add_argument("--json-output", help="Optional output file within the repository")
    args = parser.parse_args(argv)

    root = Path(args.repo).resolve(strict=True)
    if not (root / ".git").exists():
        parser.error("--repo must be a Git working tree")
    validate_safe_path(args.target, str(root))
    db_path = root / ".secureops.db"
    result = SecureOpsAgentEngine(str(root), db=Database(str(db_path)), mode=AgentMode(args.mode)).run(
        target_rel_path=args.target, trigger_event="cli"
    )
    payload = result.model_dump() if hasattr(result, "model_dump") else result.dict()
    rendered = json.dumps(payload, indent=2, default=str)
    if args.json_output:
        output = validate_safe_path(args.json_output, str(root))
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if str(payload.get("current_state")) in ("AgentState.COMPLETED", "COMPLETED") else 2


if __name__ == "__main__":
    raise SystemExit(main())
