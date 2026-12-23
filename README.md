# Trafic de mon PC

A local Windows 11 dashboard that shows which app talks to which service, explains it in plain French, and raises an alert when something looks wrong.

![Dashboard in demo mode, with made-up data](docs/demo.png)

*Demo mode, made-up data. The interface is in French.*

## Try it

Needs Windows 11 and [Python 3](https://www.python.org/downloads/).

1. Click **Code**, then **Download ZIP**, and unzip it.
2. Double-click **demo.bat** to see the dashboard with made-up data.
3. For real traffic, run **installer.bat** once (Wireshark, Npcap, Sysmon), restart, then run **lancer.bat**.

Full guide in French: [docs/demarrage.md](docs/demarrage.md). Only capture traffic on a computer and a network you are allowed to monitor.

## How it works

```
dumpcap (15 s files) -> tshark (summary) --+
Sysmon events 3 and 22 (app, DNS name) ----+--> SQLite --> 5 alert rules --> dashboard on 127.0.0.1
                                                  \--> optional AI explanations (opt-in, reviewed)
```

## Security choices

- **Packets are never kept.** Each capture file is deleted once summarised, and disk use for captures is capped at 300 MB. Passwords seen in clear text become a yes/no flag.
- **Rules decide, AI explains.** The model never decides whether something is dangerous.
- **AI is off by default.** A request holds a well-known app name, a registrable domain and a rounded volume. The user sees the exact text before the first send, every send is logged, and a domain that was explained is not sent again.
- **Sensitive domains stay local** (health, banking, public services, religion, dating, internal names, anything containing the user or PC name). A keyword list can't be complete, which is why sends are reviewed.
- **The API key lives in Windows Credential Manager**, never in a file.
- **The dashboard listens on 127.0.0.1 only**, checks the Host header (DNS rebinding), needs a per-run token (CSRF), and has a strict CSP. Network-supplied text is escaped.
- **One copy at a time.** Starting the tool closes an older copy, and the capture stops with it.
- **Daily use needs no administrator rights.** The trade-off: Npcap then lets other programs in your session capture traffic too.

## Alerts

| Rule | Possible meaning |
| --- | --- |
| Regular contact with an unnamed or new address | Malware calling its server |
| Address on Spamhaus DROP | Known criminal network |
| Over 200 MB sent in two hours to a new service | Data theft |
| Password sent without encryption (HTTP Basic, FTP) | Readable on shared Wi-Fi |
| Program running from a temp, public or download folder | Unwanted software |

## Limits

- HTTPS content is unreadable by design. With Encrypted Client Hello, the site name can be hidden too.
- Malware that behaves like a browser, uses random timing or runs inside a known app can go unnoticed. This is not an antivirus and it blocks nothing.
- On very fast downloads, some packets may be missed, so volumes can be too low.
- Capture and Sysmon reading run on a real Windows 11 Home PC. The alert rules were only tested on Linux, with simulated attacks, so the false alarm rate on real traffic is still unknown.

## Develop

`pip install -r requirements.txt pytest scapy`, then `python -m pytest tests`. `python -m trafic demo` shows made-up data.

Uses the Spamhaus DROP list, (c) The Spamhaus Project, and the Figtree font (OFL).
