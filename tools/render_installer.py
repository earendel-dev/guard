"""Render the standalone bilingual shell, desktop and Python installer resources."""
import json
from pathlib import Path
import re
import sys

root=Path(__file__).resolve().parents[1]/"packaging/linux"
messages=json.loads((root/"locales/ru.json").read_bytes())
if not all(re.fullmatch(r"[\u0400-\u04ff ]+",message) for message in messages.values()):
    raise ValueError("installer translations may contain only words and spaces")
template=(root/sys.argv[1]).read_text(encoding="utf-8")
sys.stdout.write(re.sub(r"@(setup_\d+)@",lambda m:messages[m[1]],template))
