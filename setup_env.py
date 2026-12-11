"""First-run helper: creates .env from .env.example with your password and a random session secret."""
import re
import secrets
import sys
from pathlib import Path

root = Path(__file__).resolve().parent
env = root / ".env"
if env.exists():
    sys.exit(0)

print()
print("First run: choose a password for the dashboard login (username: admin).")
print("It is shown as you type, so check nobody is looking. Press Enter when done.")
print()
while True:
    pw = input("Password (12+ characters): ").strip()
    if len(pw) < 12:
        print("  Too short: use at least 12 characters.")
        continue
    break

text = (root / ".env.example").read_text(encoding="utf-8")
text = re.sub(r"^ADMIN_PASSWORD=.*$", lambda m: f"ADMIN_PASSWORD={pw}", text, flags=re.M)
text = re.sub(r"^SESSION_SECRET=.*$", lambda m: f"SESSION_SECRET={secrets.token_hex(32)}", text, flags=re.M)
env.write_text(text, encoding="utf-8")
print("Saved settings to .env (edit it later for webhooks, intervals and so on).")
