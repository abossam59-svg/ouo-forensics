# OUO-Forensics

An asynchronous Python OSINT and digital-investigation suite. Give it an email,
phone number, username, IP address or name, and it runs a multi-phase
investigation, cross-references every lead it finds, and produces an
HTML or JSON case report.

## How it works: the 5-phase engine

| Phase | What happens |
|-------|--------------|
| 1. Initial scan | Runs the modules configured for the input type (email, phone, username, IP, name). |
| 2. Cross-reference | New usernames and identifiers are fed back into account discovery, skipping anything already scanned. |
| 3. Deep scan | Extracts profiles, photos, bios and linked identities from every account found. |
| 4. Second pass | Any new leads from the deep scan go through another round of scanning. |
| 5. Analysis & linking | Builds the social graph, timeline and consolidated identity profile. |

Each phase feeds the next, so a single starting point branches out into a tree of evidence.

## Modules (15)

| Module | Purpose |
|--------|---------|
| `accounts` | Username presence across platforms (JSON APIs, status codes, meta tags) |
| `breaches` | Breach exposure via free sources (XposedOrNot, HIBP k-anonymity, LeakCheck) |
| `email_forensics` | Email provider, DNS (MX/SPF), Gravatar and linked services |
| `phone` | Number parsing, carrier and type, messaging-platform and reverse lookups |
| `network` | IP geolocation, ASN, reverse DNS, threat feeds |
| `dns_history` | Passive DNS, subdomains, certificate-transparency logs |
| `deep_scan` | Profile extraction from discovered accounts |
| `identity` | Consolidates evidence into a single target profile |
| `social_graph` | Links accounts, emails and phones into a relationship graph |
| `timeline` | Orders evidence chronologically and spots patterns |
| `dark_monitor` | Paste-site and dark-web indicators |
| `tracker` | URL redirect chains, trackers, shortener expansion |
| `image` | EXIF metadata, reverse-image-search links |
| `doc_forensics` | Metadata from PDF, DOCX, XLSX and image files |
| `wifi_probe` | Wi-Fi probe-request capture (monitor-mode adapter and root required) |

## Installation

```bash
git clone https://github.com/abossam59-svg/ouo-forensics.git
cd ouo-forensics
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

Optional tools that unlock more checks: `exiftool`, `dig`, and the `phonenumbers` Python package.

## Usage

```bash
python ouo.py
```

Reports are written to `output/investigations/`.

## Configuration

- `config.yaml` holds concurrency, timeouts, report format and the default modules per input type.
- API keys are optional. Every module works on free sources without them. To add keys, copy
  `.env.example` to `.env` and fill in what you have. Never commit `.env`.

## Legal and ethical use

This tool is for authorized security research, digital forensics, and investigations
where you have a lawful basis to collect the information. You are responsible for
complying with the laws of your jurisdiction and the terms of service of every source
it queries. Do not use it to stalk, harass, or profile people without consent.

## License

[MIT](LICENSE) © Kareem Essam
