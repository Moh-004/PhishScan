# PhishScan

[![CI](https://github.com/Moh-004/PhishScan/actions/workflows/ci.yml/badge.svg)](https://github.com/Moh-004/PhishScan/actions/workflows/ci.yml)

A command-line tool that analyses a `.eml` email file and flags signs of phishing. You point it at a
saved email and it gives you a risk score and a list of what it found.

I built it after reading how SOC analysts triage reported phishing emails. A lot of the job is
checking the same things each time (did SPF/DKIM/DMARC pass? does the reply-to match? where do the
links really go?), so this automates that first pass. The core tool uses only the Python standard
library.

## Example

```
$ phishscan samples/phishing_paypal.eml

============================================================
  PhishScan report
============================================================
  From:     PayPal Service <service@paypal.com>  <billing@paypa1-secure.com>
  Subject:  Urgent: your account has unusual activity - verify your account...
  Links:    1   Attachments: 1
------------------------------------------------------------
  VERDICT:  High risk   (risk score 62)
------------------------------------------------------------
  [!!] HIGH: DMARC failed
  [!!] HIGH: Display name impersonates another address
  [!!] HIGH: Link text doesn't match its destination
  [!!] HIGH: Executable attachment: Invoice_2026.pdf.exe
  [!!] HIGH: Double extension: Invoice_2026.pdf.exe
  [!]  MEDIUM: SPF failed
  [!]  MEDIUM: Reply-To points to a different domain
  ...
```

## What it checks

- **Authentication** — reads the `Authentication-Results` header and flags SPF, DKIM or DMARC failures
- **Sender identity** — reply-to and return-path domains that don't match the From address, and
  display names that impersonate another address (e.g. a From name of `service@paypal.com` on an
  email actually from `paypa1-secure.com`)
- **Lookalike domains** — punycode (`xn--`) domains used to mimic a brand
- **Links** — link text that points somewhere different from the real href, raw IP-address links,
  the `@` trick, and URL shorteners that hide the destination
- **Attachments** — executable types (`.exe`, `.js`, `.hta`…), macro-enabled Office documents,
  archives, and double extensions like `invoice.pdf.exe`; each attachment is hashed with SHA-256
- **Content** — common urgency / pressure phrasing

Each finding has a severity, and the severities add up to a risk score that maps to a verdict
(Looks clean / Low risk / Suspicious / High risk).

## Safety notes

This matters for a tool that handles hostile files:

- It **never opens, runs or renders** anything. Attachments are only read as bytes and hashed, and
  the HTML body is parsed for links, not displayed.
- URLs in the report are **defanged** (`hxxp://`, `[.]`) so you can read and copy them without
  accidentally clicking a live malicious link.
- SHA-256 hashes let you look an attachment up on VirusTotal yourself without uploading the file.

## Usage

```bash
phishscan email.eml              # text report
phishscan email.eml --json       # JSON, for feeding into other tools
phishscan email.eml --fail-score 15   # exit code 1 if score >= 15 (for scripts)
```

To save an email as `.eml`: in most clients, open the message and choose "Save as" or drag it to a
folder. There are three fake sample emails in `samples/` to try it on.

## Install

```bash
git clone https://github.com/Moh-004/PhishScan.git
cd PhishScan
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## How it's built

```
phishscan/
├── parser.py     parse a .eml into a simple Email object (headers, body, links, attachments)
├── model.py      the data classes and the severity scale
├── checks.py     one small function per detection; add new ones here
├── analyzer.py   runs every check and sorts the findings
├── report.py     text and JSON output
├── domains.py    registered-domain comparison and punycode detection
└── cli.py        command-line interface
```

Each check is its own function, so they're easy to test and easy to add to.

## Tests

```bash
pytest -v          # 32 tests
ruff check .
bandit -r phishscan -c pyproject.toml
```

The tests cover domain comparison, email parsing, every check, and three end-to-end runs against the
sample emails.

## Limitations

- It reads the `Authentication-Results` header that the receiving mail server wrote; it doesn't
  re-verify SPF/DKIM/DMARC itself. If that header is missing it says so.
- Registered-domain comparison uses a short built-in list of multi-part suffixes (`co.uk` etc.)
  rather than the full Public Suffix List, to avoid a runtime download.
- Heuristics flag *indicators*, not proof. A low score doesn't guarantee an email is safe.

## What I learned

<!-- This is a starting draft. Read it, run the tool on some real emails, and rewrite it in your
     own words — an interviewer will ask you about this directly. -->

The biggest lesson was how many different ways a sender can be made to look like someone else. I
started out just checking SPF/DKIM/DMARC, but a lot of phishing passes those (the attacker owns the
sending domain, it's just not the domain they're pretending to be). That pushed me towards checking
the *relationships* in an email instead: does the reply-to match the from, does the link text match
where the link actually goes, does the display name contain a different address than the real
sender. Those mismatches catch things that pure authentication checks miss.

Some specific things I took away:

- **Handling hostile input safely.** The whole point of the tool is to read emails that might be
  malicious, so it never opens, runs or renders anything, and it defangs URLs (`hxxp://`, `[.]`) in
  its output so the report itself can't get you phished. Thinking about the tool as an attack
  surface, not just a script, was new to me.
- **Comparing domains is harder than it looks.** `mail.google.com` and `google.com` are the same
  organisation, but `paypal.com` and `paypa1-secure.com` aren't. Getting the "registered domain"
  right is what makes the mismatch checks work, and doing it properly needs the Public Suffix List.
  I used a small built-in list instead and documented the limitation.
- **Heuristics flag indicators, not proof.** A clean score doesn't mean an email is safe, so the
  report says so. Being honest about what a tool can't tell you felt important.

If I extended it, I'd add optional VirusTotal lookups for the link domains and attachment hashes,
and a batch mode for triaging a whole folder of reported emails at once.

## Ideas for later

- [ ] Optional VirusTotal lookups for link domains and attachment hashes
- [ ] Extract and flag QR codes in image attachments (quishing)
- [ ] Output in a format a SIEM can ingest
- [ ] A small batch mode for a folder of emails

## License

MIT
