<img src="assets/logo.svg" width="96" height="96" alt="phonehome logo: a house sending a signal">

# phonehome

**Catch malware calling home.** Once ransomware or a backdoor is on a machine, it has to stay in
touch with its operator, and that contact leaves patterns in network logs. phonehome reads the
logs you already collect and finds them.

```console
$ phonehome hunt conn.log dns.log
DGA       1.00  10.0.0.66
          looked up 150 machine-generated domains, e.g. qjvfjwtzift9yv.com, i7f16xbxtlnv5m.com, …
NXDOMAIN  1.00  10.0.0.66
          150 different domains failed to resolve (100% of its lookups)
BEACON    0.92  10.0.0.23 → 203.0.113.50
          every 60.07s ±0.99s, 300 times over 5.0h, ~512 bytes each
TUNNEL    0.83  *.data-sync.net
          220 unique subdomains, avg 48 chars, entropy 4.55

4 findings in 930 events
```

## What it looks for

| Behaviour | Why malware does it | How phonehome spots it |
|---|---|---|
| **Beaconing** | Implants check in on a timer for new commands | People are irregular; software ticks. Gaps between connections are scored for tight spread (median absolute deviation), share of gaps near the typical interval, symmetry (Bowley skew), and steady message sizes, in the spirit of [RITA](https://github.com/activecm/rita). Random ±jitter is tolerated; bursty human sessions are not. |
| **Generated domains (DGA)** | Malware generates thousands of names so defenders can't block them all | A character 3-gram language model scores how unnatural each name is, plus entropy, digit mixing, consonant runs and vowel share. Findings are grouped per host. |
| **NXDOMAIN bursts** | Most generated names aren't registered, so the malware fails many lookups before reaching its server | Hosts with many distinct failed domains and a high failure ratio |
| **DNS tunneling** | Data smuggled out inside DNS queries, `<encoded-data>.evil.example` | Many unique, long, high-entropy subdomains under one domain, TXT/NULL-heavy |

## Input

Point it at logs in any of these formats (detected automatically, mixed freely):

- **Zeek** `conn.log` / `dns.log`, TSV or JSON
- **JSON lines** from any tool (field names like `src_ip`, `dst_ip`, `query`, `rcode`, `ts` / `timestamp`)
- **CSV** with a header (`timestamp,src_ip,host,bytes,…`)

Timestamps may be epoch seconds or ISO 8601.

## Use

```bash
pip install "phonehome @ git+https://github.com/uppusaikiran/phonehome"

phonehome hunt conn.log dns.log                 # everything, ranked
phonehome hunt dns.log --only dga,tunnel --json # pick detectors, machine-readable
phonehome hunt *.log --min-score 0.8 --fail-on-findings   # for scheduled jobs / CI
phonehome dga qxzv7kp2mwr9tj4h.com example.org  # score names directly
```

```python
from phonehome import hunt, read

events = read("conn.log") + read("dns.log")
for finding in hunt(sorted(events, key=lambda e: e.ts)):
    print(finding.kind, finding.subject, finding.score, finding.summary)
```

## Train the DGA model on your own traffic

The built-in model learns from a small embedded word list, enough to separate popular benign
domains from generated ones (on the reference set: 0 of 32 popular domains flagged, 14 of 14
generated domains caught), but your own network is a better teacher:

```bash
phonehome train-dga benign-domains.txt -o my-dga.json    # one domain per line, or "rank,domain"
phonehome hunt dns.log -m my-dga.json
```

Use domains you know are benign, e.g. a top-sites list or your resolver's most common answers.
Models are plain JSON (n-gram counts), so they are safe to share and easy to inspect. No pickles.

## Limits

phonehome reasons about metadata only: timing, sizes and names. It never decrypts traffic and
it is a hunting aid, not a verdict. Expect benign beacons (update checkers, telemetry, NTP) and
allow-list them in your workflow. CDN and analytics hostnames can look random; train on your own
benign traffic to reduce that.

## How it works

```
src/phonehome/
├── events.py    Zeek TSV / JSON lines / CSV → one Event shape
├── beacon.py    interval and size regularity per (source, destination)
├── dga.py       character n-gram model + randomness features
├── dns.py       NXDOMAIN bursts and tunneling per domain
├── hunt.py      run detectors, group and rank findings
└── cli.py       hunt · dga · train-dga
```

## Develop

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest && ruff check .
```

Tests generate a synthetic day of traffic (an implant beaconing, a person browsing, a
DGA-infected host and a DNS tunnel) in all three log formats. Every detector must find its
target and leave the person alone.

## History

Version 1 (2018) was `ransom_c2c_detector`: a single-domain DGA classifier trained on the Alexa
top-1M and DGA lists, with 60 MB of data and pickled models in the repository. Version 2 keeps
its core (n-gram DGA scoring and training your own model) and widens the view from one domain to
whole network logs.

## License

MIT
