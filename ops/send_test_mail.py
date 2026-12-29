"""Sends one real message with the settings of this server, to prove that e-mail works. Nothing secret is printed.

    python ops/send_test_mail.py you@example.com

Run it where the settings are, for example in a shell with the same environment as the service."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from core import brand, mailer  # noqa: E402

if __name__ == "__main__":
    if len(sys.argv) != 2 or "@" not in sys.argv[1]:
        sys.exit(__doc__)
    if not mailer.configured():
        sys.exit("E-mail is not set up. See docs/DEPLOYMENT.md")
    ok = mailer.send(sys.argv[1], "Test message", ["If you can read this, QuantumGuard can send e-mail.", "Check that it did not arrive in spam, and that the sender is right."], ("Open the site", brand.SITE))
    print(f"Accepted by the mail server ({mailer.transport()}). Now look in the inbox." if ok else "Not sent. The reason is in the line above.")
    sys.exit(not ok)
