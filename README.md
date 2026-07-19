# ssti_full_shell
Automated RCE shell for the Esh-Sewa CTF challenge.


This script exploits a chain of vulnerabilities found in the Hacking-Hub CTF “Esh-Sewa”:

Weak JWT secret (cybernepal) → KYC bypass

Blind Jinja2 SSTI in the username field → RCE

For each command you type, it handles the entire exploit sequence so you don't have to manually register, tamper JWTs, buy tickets, and scrape output.

🚀 Quick Start
bash
# Install deps
pip install pyjwt requests

# Run (replace base-url with your CTF instance)
python ssti_full_shell.py \
  --secret cybernepal \
  --base-url https://<your-instance>.ctfhub.io
Then type commands like:

text
ssti$ id
ssti$ pwd
ssti$ ls -la /
ssti$ cat /flag.txt
🧠 Special Commands
Command	Effect
:grep	Show the entire HTML page (useful for large outputs)
:template <name>	Switch SSTI template (e.g., :template cycler)
exit	Quit
⚠️ Note
This script is purpose‑built for the specific CTF challenge (Esh-Sewa on Hacking-Hub).
It hardcodes endpoint paths and assumes the JWT secret is cybernepal. It is not a generic SSTI or JWT exploit tool.

