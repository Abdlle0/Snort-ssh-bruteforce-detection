# SSH Brute-Force Detection with Snort

A home-lab project in which I attacked an SSH server with my own brute-force script, detected the attack with Snort IDS/IPS rules, and built a live terminal dashboard to triage the alerts.

Built for the CS3SMC (System Management, Access and Control) module at Aston University, autumn 2026.&#32;

**Skills shown:** Python, network intrusion detection (Snort), writing detection rules, log parsing with regular expressions, SSH, packet analysis with Wireshark, and setting up a lab of virtual machines.

---

## What's in this repo

| File | What it does |
| --- | --- |
| `brute.py` | SSH brute-force attack script (Python, [paramiko](https://www.paramiko.org/)). Tries each password in `passwords.txt` against one user and logs a timestamp for every attempt. |
| `passwords.txt` | Small wordlist for the lab. The target account was a throwaway user on an isolated lab VM. |
| `dashboard.py` | Live Snort alert dashboard in the terminal (Python, [Textual](https://textual.textualize.io/)). It tails Snort's alert log, parses each alert with a regex, and shows the alerts in a table you can filter, with a detail panel. |
| `local.rules` | My Snort rules: a per-connection SSH alert (SYN packets to port 22) and a rate-based rule that alerts when one source sends 20 or more matching packets within 60 seconds. |

## Lab setup

Two VirtualBox VMs on an isolated NAT network, `192.168.100.0/24`:

| Role | VM | IP |
| --- | --- | --- |
| Attacker | Kali Linux | 192.168.100.3 |
| Target + IDS | Ubuntu (OpenSSH server, Snort 2.9) | 192.168.100.4 |

The attack, Snort and the dashboard all ran inside this lab. Nothing was aimed at a real system.

## How it works

### 1. The attack: `brute.py`

- Reads the wordlist and makes a new SSH connection for each password.
- Tests passwords only: `look_for_keys=False` and `allow_agent=False` stop Paramiko from falling back to SSH keys, so every attempt really is a password guess.
- Writes a timestamp (`datetime.now()`) for every attempt to `brute_log.txt`. This made it possible to match each attempt against the Snort alerts and Wireshark packets during validation.
- Treats a wrong password (`AuthenticationException`) and a connection problem (`SSHException`) as separate cases, and stops once a password works.

### 2. Detection: Snort rules

Rules file: `local.rules`

Two rules work as layers: one gives visibility of every connection, the other flags the attack pattern.

| SID | What it matches | Why |
| --- | --- | --- |
| 2000001 | Any TCP SYN to port 22 on the target (`flags:S`) | One alert per new SSH connection. `brute.py` opens a fresh connection for every password, so each guess shows up as its own alert. |
| 2000002 | 20 or more packets to port 22 from one source within 60 seconds (`threshold: type threshold, track by_src, count 20, seconds 60`) | Turns many individual events into one "this looks like brute force" alert, tracked per attacking IP. |

**What I learned while testing:**

- **Packets are not login attempts.** Rule 2000002 has no `flags` option, so it counts every packet to port 22: the TCP handshake, SSH key exchange and authentication. A single login attempt is many packets, so the threshold is reached after only a few guesses. A single legitimate session could also reach it, which makes false positives possible.
- **Rule 1 alone is noisy.** It also fires on every normal admin login, so it gives visibility rather than detection. The rate-based rule is what separates an attack from normal use.

**How I'd improve the rules:**

- Add `flags:S` to rule 2000002 so it counts connection attempts, not packets.
- Use `detection_filter` or an `event_filter`, because the Snort 2.9 manual marks the `threshold` keyword as deprecated.
- Use `$HOME_NET` instead of a hard-coded IP, so the rules work on any network.

### 3. Triage: `dashboard.py`

A terminal UI that turns Snort's raw alert log into something an analyst can work with:

- **Live updates.** It opens `/var/log/snort/alert`, jumps to the end and checks for new lines every 0.3 seconds, so new alerts show up without a restart.
- **Parsing.** A regex with named groups pulls the timestamp, SID, message, priority, protocol, source and destination out of each fast-format alert line.
- **Filtering.** A search box filters the table by SID, IP address or message text. New alerts that arrive while a filter is set still follow it.
- **Detail view.** Selecting a row shows the full alert, with the IPs and ports split out.

## Running it (lab use only)

> ⚠️ `brute.py` is an attack tool. Only run it against machines you own or have written permission to test.

```bash
pip install paramiko textual

# On the attacker VM (edit the target IP/username in brute.py first)
python3 brute.py

# On the IDS VM: Snort must write fast-format alerts to /var/log/snort/alert
python3 dashboard.py   # may need sudo to read the Snort log
```

## Known limitations and next steps

Being honest about these is part of the job:

- The detail panel expects every address in `IP:port` form. An alert without ports, such as ICMP, would crash it. The fix is to check before splitting.
- The regex expects alerts without a `[Classification: ...]` field. Rules that set `classtype` would need the pattern extended.
- The target IP, username and log path are hard-coded. Command-line arguments would make the tools reusable.
- `brute.py` attempts are sequential and slow on purpose. It was built to create detectable traffic, not to be fast.

## How this was built (AI use)

Both scripts in this repo are my own code. The commit history shows how they grew, step by step, from 5 to 6 November 2026.  I also had feedback and debugging help from an AI tutor (Claude) while writing the dashboard. The detection values in the rules were my own choice.
