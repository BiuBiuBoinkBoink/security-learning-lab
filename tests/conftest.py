import sys
from pathlib import Path

# Lab folders aren't packages (their names start with digits), so put each
# one on sys.path and import the scripts as plain modules.
for lab in sorted((Path(__file__).parent.parent / "labs").iterdir()):
    if lab.is_dir():
        sys.path.insert(0, str(lab))
