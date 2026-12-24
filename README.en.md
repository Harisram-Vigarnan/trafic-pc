[Français](README.md) | **English**

# Trafic de mon PC

**Do you know who your computer is talking to right now?** I didn't.

Even when you do nothing, your apps keep contacting servers all over the internet. Most of it is normal. But if a program were quietly sending your files somewhere, would you notice?

This tool shows, in simple French, which app on your PC is talking to which service, and warns you when something looks wrong.

![Dashboard in demo mode, with made-up data](docs/demo.png)

*Demo mode, with made-up data. The interface is in French.*

## What it is for in real life

- **Understand what your PC does behind your back.** See that Spotify is contacting its own servers, and that it's normal.
- **Spot a program that behaves strangely**, like one running from your Downloads folder and going online.
- **Notice a possible data leak**, when a lot of data suddenly goes to a service you have never used.
- **Know when a password travels without protection**, so that others on the same Wi-Fi could read it.

It warns you, but it doesn't block anything, and it doesn't replace an antivirus.

## How I got the idea

I'm a student interested in cybersecurity. I know how to use Wireshark, the go-to tool for looking at a computer's traffic. It shows everything, and that's exactly the problem: thousands of technical lines, where you already need to know what to look for.

So I asked myself a simple question: **what if Wireshark spoke like everyone else?** I wanted to see everything going in and out of my PC, understand at a glance what is normal, and be warned when it isn't. And I wanted it to be useful to someone who has never opened Wireshark.

## What I brought to it

- **The idea and the goal:** take an expert tool and turn it into one anyone can read.
- **Simplicity:** one clear sentence per service, with technical details only for those who want them.
- **Privacy first:** I accepted online AI only if sending data was safe. So it is off by default, and I do without it.
- **A light tool:** it had to run on my PC, with 8 GB of RAM and little storage. So there is no local AI model and no Docker.
- **Real-world testing:** I tested it on my own Windows 11 traffic, with my VPN. This revealed failures that simulations had missed, such as a capture refused because of the Microsoft Store version of Python. They were fixed, version after version.

## Try it

You need Windows 11 and [Python 3](https://www.python.org/downloads/).

1. Click **Code**, then **Download ZIP**, and unzip it.
2. Double-click **demo.bat** to see the dashboard with made-up data.
3. To see your real traffic, run **installer.bat** once, restart your PC, then run **lancer.bat**.

The installer adds Wireshark and Npcap, which read the traffic, and Sysmon, which tells which app it belongs to. The full guide is in French: [docs/demarrage.md](docs/demarrage.md).

Only use it on a computer and a network you are allowed to monitor.

## How it works

1. **Listen:** Wireshark's capture tool records the traffic in short 15-second pieces.
2. **Identify:** Sysmon tells which app opened each connection.
3. **Summarise:** the tool keeps the app, the service and the amount of data, then deletes the recording.
4. **Check:** five rules look for suspicious behaviour.
5. **Show:** everything appears on a page that only your PC can open.

## What triggers an alert

| What the tool sees | What it could mean |
| --- | --- |
| An app regularly contacts an unknown or new address | Malware calling its server |
| An address is on a public list of criminal networks | Contact with a known dangerous network |
| More than 200 MB go to a new service in two hours | Stolen data |
| A password is sent without encryption | Someone on the same Wi-Fi could read it |
| A program runs from a temporary, public or download folder | Unwanted software |

An alert is a reason to look closer, not proof of an attack.

## Your privacy

- **Your traffic is not kept.** Each recording is deleted once it has been summarised.
- **Passwords are never saved.** The tool only notes that one was sent without protection.
- **The dashboard stays on your PC.** Other devices can't open it.
- **AI explanations are optional and off by default.** I leave them off myself. If you turn them on, you see the exact text before the first send. It only contains the app name, the site's domain and a rounded amount of data. A filter keeps sensitive sites, such as health or banking, on your PC, but it can't know them all.
- **The rules raise the alerts, not the AI.**

## What it can't do

- It can't read the content of encrypted pages (HTTPS), and that's a good thing.
- Clever malware that hides inside a normal app can go unnoticed.
- During very fast downloads, it can miss some data.
- It runs on my own Windows 11 PC, but the alerts were only tested with simulated attacks. I don't know yet how many false alarms it gives in daily use.

## How I used AI

I built this project with **Claude**, Anthropic's AI assistant. I decided what to build, for whom and within which limits, then tested each step on my PC and asked for fixes. Claude helped me with the code, especially linking each connection to an app, the alert rules, the protection of the dashboard and the automatic tests.

## For developers

```
pip install -r requirements.txt pytest scapy
python -m pytest tests
```

## Credits

- [Spamhaus DROP](https://www.spamhaus.org/): the public list of criminal networks used by one of the alerts. © The Spamhaus Project.
- [Figtree](https://github.com/erikdkennedy/figtree): the free font used in the dashboard, under the Open Font License (OFL).
- [Wireshark](https://www.wireshark.org/), [Npcap](https://npcap.com/) and [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon): the tools that make the capture possible.
