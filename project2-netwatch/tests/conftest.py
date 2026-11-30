import sys
from pathlib import Path

# Add repo root and project2-netwatch to sys.path
repo_root = Path(__file__).resolve().parent.parent.parent
netwatch_root = repo_root / "project2-netwatch"

for p in (str(repo_root), str(netwatch_root)):
    if p not in sys.path:
        sys.path.insert(0, p)
