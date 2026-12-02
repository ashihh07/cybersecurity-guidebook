# Chapter 12: Advanced Topics

**Cybersecurity Guide Book | Roadmap step 12 of 12** | Author: [ashihh07](https://github.com/ashihh07)

[Back to roadmap](../README.md) | [Previous: Chapter 11 Blue Team / SOC](../11-blue-team-soc/README.md)

> Chapter 11 asked "is this really an incident?" This final chapter is what happens once the answer is yes: someone has to open the malware, image the disk, know who is likely behind it, and decide which side of the table they want to sit at next.

---

## About this chapter

Eleven chapters have built, in order, a working mental model of a target: its network, its hosts, its code, its web layer, its exposure, its risk, how it gets broken into, what the traffic looks like, where it now lives in the cloud, and how a SOC watches all of it. This final chapter covers the four specialisms most entry-level roles eventually branch toward, and gives you enough of each to make an informed choice about where to go deeper.

The roadmap lists four items:

- **Malware analysis:** figuring out what a malicious file actually does, safely.
- **Digital forensics:** reconstructing what happened on a disk or in memory, soundly enough to be believed.
- **Threat intelligence:** knowing who is likely attacking you, and how they usually operate.
- **Red Team / Purple Team:** the two ends of Chapter 8's offensive work, formalised into ongoing roles.

### How each topic is built

- **Concept**: what it is and why it exists.
- **Attacker view**: what the people on the other side of this work are doing.
- **Defender view**: how this specialism is actually practised day to day.
- **Labs**: everything runs on your own machine, in an isolated VM, on samples built specifically for safe practice.

### Contents

| # | Section | Roadmap item covered |
|---|---------|----------------------|
| 1 | [Choosing a specialism](#1-choosing-a-specialism) | Orientation |
| 2 | [Malware analysis](#2-malware-analysis) | Malware Analysis |
| 3 | [Digital forensics](#3-digital-forensics) | Digital Forensics |
| 4 | [Threat intelligence](#4-threat-intelligence) | Threat Intelligence |
| 5 | [Red Team and Purple Team](#5-red-team-and-purple-team) | Red Team / Purple Team |
| 6 | [Hands-on labs](#6-hands-on-labs) | Practice for all of the above |
| 7 | [Quick revision sheet](#7-quick-revision-sheet) | Tables and commands |
| 8 | [Self-check quiz and answers](#8-self-check-quiz) | Test yourself |
| 9 | [Finishing the roadmap](#9-finishing-the-roadmap) | Closing the book |

> [!WARNING]
> **Ground rule. This chapter handles the most dangerous material in this book.**
> - **Never run real, live malware on your main machine, or on a VM connected to a real network.** Use an isolated, host-only, snapshotted VM with no shared folders and no internet access, and revert the snapshot after every sample.
> - Only use malware samples from a source built for safe practice (see section 2). Never download "real" malware from a forum, a cracked-software site, or anywhere else out of curiosity. Some jurisdictions also restrict possessing or distributing live malware; know your local law.
> - Everything in this chapter is for defensive understanding, authorised testing, and your own lab. None of it is for use against systems or people without explicit, written permission.

---

## 1. Choosing a specialism

### Concept

The four topics in this chapter are usually **separate career tracks** past the entry level, not one combined job. A short map of where each tends to sit:

| Specialism | Typical title | Spends most of the day | Builds most directly on |
|------------|----------------|--------------------------|----------------------------|
| **Malware analysis** | Malware Analyst, Reverse Engineer | Taking a suspicious file apart to say exactly what it does | Chapter 3's code reading, Chapter 2's OS internals |
| **Digital forensics** | DFIR Analyst, Forensic Examiner | Reconstructing what happened on a disk or in memory, for an investigation or legal process | Chapter 2's file system and processes, Chapter 11's incident response |
| **Threat intelligence** | CTI Analyst | Tracking who is attacking, with what tools, and why | Chapter 6's OSINT, Chapter 11's hunting hypotheses |
| **Red Team / Purple Team** | Red Teamer, Adversary Simulation | Acting as a realistic, sustained adversary against one organisation's detection and people | Chapter 8's exploitation, Chapter 9's evasion ideas |

There is no need to pick one forever at this stage. A SOC Analyst role (this book's starting target) routinely touches all four in small amounts: reading a sandbox report, pulling evidence off a compromised host, checking a threat feed, or supporting a red team exercise. This chapter's job is to make sure none of the four is a mystery the first time it lands on your desk.

---

## 2. Malware analysis

### Concept

**Malware analysis** answers one question in increasing depth: *what does this file actually do?* It is usually split into two approaches, used together.

| Approach | What you do | Finds | Risk |
|----------|-------------|-------|------|
| **Static analysis** | Examine the file **without running it**: strings, structure, hashes, signatures | Obvious indicators, packing, some capability hints | Safe; the file never executes |
| **Dynamic analysis** | **Run** the file in a controlled, isolated environment and observe it | What it actually does: files written, network calls made, persistence set | Requires strict isolation (the warning at the top of this chapter) |

### Static analysis, step by step

```bash
file suspicious.exe                       # what kind of file is this, really?
sha256sum suspicious.exe                  # a unique fingerprint (Chapter 3), for lookups and sharing
strings suspicious.exe | less             # readable text buried in the binary: URLs, error messages, file paths
strings suspicious.exe | grep -iE "http|\.exe|cmd\.exe|powershell"
```

| Tool | What it adds |
|------|---------------|
| **VirusTotal** (website or API) | Submits a **hash** (never upload a sensitive or confidential file) and shows whether 70+ antivirus engines already recognise it, plus community notes |
| **PEStudio** | Static analysis built specifically for Windows PE files: imports, strings, suspicious indicators, all without running the file |
| **Ghidra** / **IDA** | Disassemblers: turn machine code back into readable assembly (and, for Ghidra, a decompiled pseudo-C view) to read the program's actual logic |
| **YARA** | A pattern-matching language for identifying malware families by their static content (strings, byte sequences) |

```bash
# A minimal YARA rule: flag any file containing one of these two identifying strings
cat > first.yar <<'EOF'
rule Suspicious_Strings
{
    strings:
        $a = "cmd.exe /c" nocase
        $b = "VirtualAllocEx"
    condition:
        any of them
}
EOF
yara first.yar suspicious.exe
```

A YARA rule is Chapter 9's Suricata rule and Chapter 11's Wazuh rule, written for **file content** instead of network traffic or log events. Same idea: match a pattern, raise an alert, everywhere this book has used the word "rule."

### Dynamic analysis, step by step

```text
1. Isolated VM, host-only network, no shared folders, snapshot taken BEFORE running anything
2. Start monitoring tools (Process Monitor and Process Explorer on Windows; or just ps/ss/tcpdump, Chapters 2 and 9, on Linux)
3. Run the sample
4. Observe: new processes, new files, registry/config changes, network connections attempted
5. Record everything, then REVERT THE SNAPSHOT -- never reuse an infected VM
```

| Tool | Role |
|------|------|
| **A hypervisor snapshot** (VirtualBox, VMware) | The single most important safety control: always revert, never "clean up by hand" |
| **Process Monitor / Process Explorer** (Sysinternals) | Live view of every file, registry and process event on a Windows analysis VM |
| **Wireshark / tcpdump** (Chapter 9) | What the sample actually tried to reach on the network |
| **Any.run, Cuckoo/CAPE Sandbox** | Automated sandboxes: run a sample in an isolated environment and generate a full behaviour report without you building the VM by hand |

Any.run and VirusTotal both let you submit **and view other people's already-submitted** samples and reports, which is an excellent way to see real dynamic analysis output without ever running a live sample yourself while you are starting out.

> [!CAUTION]
> **Attacker view**
> - Malware authors actively defend against this chapter's techniques: **packing** and **obfuscation** make static analysis harder to read, and **sandbox evasion** (checking for a real mouse, a plausible amount of RAM, or signs of being watched, and simply not running the malicious payload if it detects an analysis environment) defeats naive dynamic analysis.
> - Malware increasingly operates **in memory only**, writing little or nothing to disk, specifically to leave weaker traces for exactly the kind of analysis in sections 2 and 3.

> [!TIP]
> **Defender view**
> - You do not need to be a reverse engineer to get real value here. Reading a **sandbox report** (Any.run, or your SOC's own Cuckoo/CAPE instance) well enough to pull out indicators (file hashes, contacted domains and IPs, dropped file names) and feed them back into your SIEM (Chapter 11) is a genuinely common, valuable SOC skill.
> - A hash lookup against VirusTotal or a threat feed is often the fastest possible triage step for "is this file actually a known bad one?", directly feeding Chapter 11's triage question "is this normal, and does it matter?"

---

## 3. Digital forensics

### Concept

**Digital forensics** reconstructs what happened on a system, soundly enough that the conclusion holds up to scrutiny, whether that scrutiny is a manager, an auditor, or a court. The word that separates forensics from ordinary investigation is **soundness**: every step must be repeatable and defensible.

### Chain of custody and evidence handling

Chapter 11 introduced **chain of custody**. In forensics it is the backbone of everything:

| Principle | In practice |
|-----------|-------------|
| **Document everything** | Who collected what, from where, when, and how |
| **Work from a copy, never the original** | Take a forensic image first; analyse the image |
| **Prove the copy is faithful** | Hash the original and the image (Chapter 3's `sha256sum`); matching hashes prove the copy is identical |
| **Write-protect the source** | A hardware write-blocker (or a read-only mount) when imaging a physical disk, so the act of analysis cannot itself change the evidence |

```bash
sha256sum /dev/sdb                                  # hash the original device before touching it
sudo dd if=/dev/sdb of=evidence.img bs=4M status=progress   # a bit-for-bit forensic image
sha256sum evidence.img                               # must match the original device's hash
```

### Disk forensics

| Tool | Role |
|------|------|
| **Autopsy** (built on **The Sleuth Kit**) | Free, graphical forensic suite: browse a disk image's file system, recover deleted files, extract timelines, search keywords |
| **The Sleuth Kit** command-line tools | `fls`, `icat` and others, for scripting the same analysis Autopsy does graphically |

```bash
sudo apt install sleuthkit
fls -r evidence.img | less                 # list every file, including deleted ones, recursively
icat evidence.img <inode-number> > recovered_file
```

A deleted file is often still fully present on disk; deletion usually only removes the file system's **pointer** to it (Chapter 2's file system concepts, from the other side), which is exactly why `fls`/`icat`-style recovery works at all.

### Memory forensics

RAM holds things a disk image never will: running processes, open network connections, injected code, and encryption keys in use at the moment of capture, exactly the "most volatile, collect it first" idea from Chapter 11's order of volatility.

```bash
# Acquiring memory (do this BEFORE powering off, per Chapter 11's containment guidance)
# Linux: LiME (Linux Memory Extractor), loaded as a kernel module
# Windows: a tool such as Magnet RAM Capture or WinPMem

# Volatility 3 is the current, actively maintained version (Volatility 2 was deprecated in 2025)
pip install volatility3 --break-system-packages
vol -f memory.raw windows.pslist                 # list running processes at the moment of capture
vol -f memory.raw windows.netscan                 # network connections present in memory
vol -f memory.raw windows.cmdline                 # the exact command line each process was launched with
vol -f memory.raw linux.pslist                     # Linux equivalent
```

Volatility 3 determines the operating system and version from the memory image itself, rather than requiring a manually chosen profile as the older Volatility 2 did. Its plugin names (`windows.pslist`, `linux.bash`) directly mirror the live commands you already know from Chapter 2 (`ps`, shell history), applied to a frozen snapshot of memory instead of a running system.

### Timeline analysis

Forensic tools can merge file system timestamps, log entries and other time-stamped artifacts into one **timeline**, the same correlation idea from Chapter 11's multi-log incident story, built as a dedicated technique:

```text
10:14:58  File created: C:\Users\alice\AppData\Local\Temp\update.exe
10:15:02  Process started: update.exe (PID 4821)
10:15:03  Registry key modified: ...\Run\WindowsUpdate = "update.exe"
10:15:05  Network connection: 203.0.113.50:443
```

Reading this top to bottom tells a complete, defensible story: a file dropped, executed, set itself to persist, and called out, each line independently timestamped by the operating system itself rather than by an analyst's say-so.

> [!CAUTION]
> **Attacker view**
> - **Anti-forensics** techniques exist specifically to defeat this section: secure deletion tools that overwrite freed disk space, timestamp manipulation (changing a file's recorded creation/modification time), and memory-only payloads that leave nothing on disk to image at all.
> - Full-disk encryption, while a genuine security control, also means forensic imaging after the fact may be useless without the key, which is one reason memory acquisition **before** a system is powered off matters so much.

> [!TIP]
> **Defender view**
> - The forensic principle "work from a copy, hash both, document every step" protects **you** as much as the investigation: a defensible chain of custody is what lets your findings be trusted and acted on, rather than dismissed.
> - Decide your organisation's memory-and-disk acquisition plan **before** an incident, as part of Chapter 11's "Preparation" phase. Deciding how to image a disk for the first time during a live incident costs time you do not have.

---

## 4. Threat intelligence

### Concept

**Threat intelligence (CTI)** is information about adversaries, turned into something that changes a decision. Information that does not change what anyone does is just news, not intelligence.

### The three altitudes

| Level | Audience | Answers | Example |
|-------|----------|---------|----------|
| **Strategic** | Executives, risk owners | What threats matter to this business, over months to years? | "Ransomware targeting our sector grew 40% this year" |
| **Operational** | SOC leads, incident responders | What campaign or actor is active right now, and how do they typically operate? | "This actor usually gains access via phishing, then uses tool X for persistence" |
| **Tactical** | SOC analysts (Chapter 11), day to day | What are the specific, actionable indicators, right now? | "Block this hash, this IP, this domain" |

### The Pyramid of Pain

A widely used way to think about **which indicators are worth collecting**, from easiest-for-an-attacker-to-change (and so least valuable, long-term) to hardest:

```text
TTPs (tactics, techniques, procedures)   <- hardest for an attacker to change; most valuable
Tools
Network/Host artifacts
Domain names
IP addresses
Hash values                              <- easiest for an attacker to change; least valuable, long-term
```

A single file hash (bottom of the pyramid) is trivially defeated by changing one byte of the file. An actor's **TTPs**, the actual sequence of techniques they use (such as a specific persistence method from Chapter 8, or a specific initial-access pattern), are far harder and more costly for them to change, which is why Chapter 11's "write a detection rule for the technique, not just the sample" advice sits at the top of this same pyramid.

### Indicators of Compromise (IOCs) and ATT&CK

Chapters 6 and 8 already introduced **MITRE ATT&CK** technique IDs (T1595, T1110, and others). Threat intelligence is where that framework is used at its fullest: describing an entire campaign as a sequence of ATT&CK techniques, which lets completely different organisations compare notes about the same adversary using the same vocabulary.

```text
IOC types you already know how to use from earlier chapters:
  File hash         (Chapter 3's sha256sum, section 2 of this chapter)
  IP address        (Chapters 1, 6, 9)
  Domain name        (Chapters 1, 6)
  Email address / sender pattern   (Chapter 6's OSINT)
```

### Structured sharing: STIX and MISP

Large organisations do not share threat intelligence as free text; they use a structured, machine-readable format so it can be imported directly into a SIEM (Chapter 11) or firewall. **STIX (Structured Threat Information Expression)** is the dominant standard; **MISP (Malware Information Sharing Platform)** is a widely used open-source platform for storing, correlating and sharing exactly this kind of structured intelligence between organisations.

### Where to practise, freely

| Source | What it offers |
|--------|------------------|
| **MITRE ATT&CK** (attack.mitre.org) | The framework itself, free and searchable |
| **AlienVault OTX** | A free, community threat-intelligence sharing platform |
| **VirusTotal** | Hash, domain and IP lookups (section 2) |
| **Vendor threat reports** (Mandiant, CrowdStrike, Microsoft, and others) | Regularly published, free, detailed write-ups of real campaigns, usually mapped to ATT&CK |

> [!CAUTION]
> **Attacker view**
> - Sophisticated actors deliberately alter their tools and infrastructure specifically to push their indicators back down the Pyramid of Pain, forcing defenders to keep re-detecting them from scratch at the cheap, easily-changed end (hashes, IPs) instead of the expensive, hard-to-change end (TTPs).
> - **False flag** operations (deliberately using another actor's known tools or techniques) exist specifically to mislead attribution, which is part of why confident, public attribution claims are treated cautiously by serious analysts.

> [!TIP]
> **Defender view**
> - Chapter 11's threat hunting hypotheses should, in a mature SOC, come directly from operational threat intelligence: "this actor, who targets our sector, is known to use this technique" is a far stronger hunt starting point than a hunch alone.
> - Spend intelligence effort near the top of the pyramid where you can. A detection built around a specific **technique** survives an attacker changing their hash or IP; a detection built only around a hash does not.

---

## 5. Red Team and Purple Team

### Concept

Chapter 8 taught penetration testing techniques. **Red Team** and **Purple Team** are what those techniques become when practised as an ongoing discipline rather than a single engagement.

| | Penetration test (Chapter 8) | Red Team | Purple Team |
|---|-------------------------------|----------|--------------|
| **Goal** | Find as many exploitable flaws as reasonably possible | Test detection and response against a realistic, sustained adversary simulation | Deliberately improve detection, together, in real time |
| **Scope** | Usually broad across a system or application | Usually narrow: specific objectives (such as "reach the finance database"), using whatever path works | A specific set of techniques, chosen in advance |
| **Defenders told?** | Sometimes | **Usually not** (tests real-world detection) | **Yes**, and actively involved |
| **Typical length** | Days to a few weeks | Weeks to months | A single coordinated session, or a short series |
| **Primary output** | A findings report | A narrative of what was achieved and, critically, **what the defenders did or didn't catch** | Immediate, two-way feedback and new detection rules |

### A Red Team engagement, end to end

```text
1. Define objectives (not just "find bugs"): e.g. "demonstrate access to the customer database"
2. Reconnaissance and initial access (Chapters 6, 5, 8)
3. Establish a foothold and persistence (Chapter 8)
4. Move laterally toward the objective (Chapter 8's pivoting)
5. Achieve the objective, or determine that it is not reasonably achievable
6. Report: not just "we got in", but specifically what the SOC detected, when, and what it missed
```

The single most valuable output of a Red Team engagement, for the organisation's actual security, is usually **not** "attackers can get in" (most organisations already assume that). It is the precise, specific record of **which of their own detections fired, which didn't, and why**, which feeds straight back into Chapter 11's detection library.

### A Purple Team session, end to end

```text
1. Red Team picks ONE specific ATT&CK technique to execute (e.g. T1053, scheduled task persistence, from Chapters 2 and 8)
2. Red Team executes it, live, while Blue Team watches their own tools in real time
3. Did an alert fire? If yes: tune it. If no: write a new detection rule for it, together, right there
4. Red Team executes the SAME technique again, immediately, to confirm the new/tuned detection now fires
5. Move to the next technique
```

This is Chapter 11's "a good hunt often ends by writing a detection rule" idea, except scheduled, collaborative, and exhaustive across a whole list of known techniques rather than one hypothesis at a time. It is widely considered one of the fastest ways to measurably improve a SOC's real detection coverage.

> [!TIP]
> **Defender view**
> - If you are choosing between offensive and defensive specialisms, Purple Team work is worth knowing about specifically because it sits exactly on the line between Chapter 8's techniques and Chapter 11's detections, and many practitioners find it the most direct, satisfying way to see offensive skill immediately turn into defensive improvement.
> - A Red Team engagement that finds "nothing new was caught" is not automatically good news; check whether that is because detection is genuinely strong, or because the techniques chosen were too easy to catch to be a meaningful test, exactly the same "is this hunt hypothesis actually testing something hard" question from Chapter 11.

---

## 6. Hands-on labs

Every lab uses safe, purpose-built samples and your own isolated VM. Write each one up: goal, steps, evidence, and what you learned.

### Lab 1: Static analysis of a known-safe test file

Download the **EICAR test file** (a standard, harmless string that every antivirus engine recognises as a test signature, available from eicar.org), and a small legitimate `.exe` of your choosing from your own system for comparison.

```bash
file eicar.com
strings eicar.com
sha256sum eicar.com
```

**Goal:** confirm your antivirus (if installed) flags the EICAR file by name as a test file, and compare its `strings` output with a real small executable to see the difference between "a file designed to be recognised" and ordinary program content.

### Lab 2: Write and test a YARA rule

Using the YARA rule from [section 2](#2-malware-analysis), create two small text files: one containing the string `VirtualAllocEx` somewhere in it, one that does not.

```bash
yara first.yar file_with_string.txt
yara first.yar file_without_string.txt
```

**Goal:** confirm the rule matches only the first file, then add a second condition requiring **both** strings (`all of them` instead of `any of them`) and confirm neither test file matches anymore.

### Lab 3: Submit a hash to VirusTotal

Take the SHA-256 hash of a file you are confident is safe (such as a Linux distribution's own signed package, or the EICAR file from Lab 1), and look it up on VirusTotal's website using the hash only, never uploading anything sensitive.

**Goal:** read a real VirusTotal report end to end, and identify where it shows detection names, file behaviour (if available), and community comments.

### Lab 4: Read a public sandbox report

On Any.run or a similar public sandbox's website, open one of the many already-submitted, publicly shared analysis reports for a well-known malware family.

**Goal:** extract three concrete indicators (a hash, an IP or domain, and a specific behaviour such as a registry change) from the report, and explain how each one maps onto the Pyramid of Pain from [section 4](#4-threat-intelligence).

### Lab 5: Image and recover a file with Autopsy

Create a small USB drive or virtual disk image in your lab, put a few files on it, delete one, then image the drive:

```bash
sudo dd if=/dev/sdX of=lab_evidence.img bs=4M status=progress
sha256sum /dev/sdX lab_evidence.img    # confirm they match
```

Open `lab_evidence.img` in Autopsy as a new case.

**Goal:** recover the deleted file from the image using Autopsy's file recovery view, and separately using `fls`/`icat` from the command line, and confirm both methods produce the same recovered content.

### Lab 6: Capture and analyse your own memory

```bash
# On a Linux lab VM, using LiME (build instructions are in its GitHub repository)
sudo insmod lime.ko "path=/tmp/memory.lime format=lime"

pip install volatility3 --break-system-packages
vol -f /tmp/memory.lime linux.pslist
vol -f /tmp/memory.lime linux.bash
```

**Goal:** find, in the Volatility output, the exact process you used to run the capture command itself, and explain what that proves about how complete a live memory capture is.

### Lab 7: Build a Pyramid of Pain for one of your own earlier labs

Pick any one lab from Chapters 6, 8 or 9 that generated clear evidence (a scan, an exploit, a captured callback).

**Goal:** list every indicator that activity produced (hashes, IPs, specific commands, the overall technique) and place each on the Pyramid of Pain, then write one sentence on which single indicator you would prioritise detecting, and why.

### Lab 8: Design a one-technique Purple Team session

Pick one MITRE ATT&CK technique referenced anywhere in this book (for example T1110 brute force from Chapter 6, or T1053 scheduled task persistence from Chapters 2 and 8). Write a short plan: how the Red side would execute it in your lab, what the Blue side (your Chapter 11 Wazuh/Splunk setup) should watch for, and the specific detection rule to write if nothing fires.

**Goal:** actually execute your plan end to end in your lab, confirm whether your existing detections caught it, and if not, write and test the new rule, exactly as section 5 describes.

> [!NOTE]
> **Next step:** pick the one specialism from this chapter that interested you most, and go deep on a dedicated platform room (TryHackMe and Hack The Box both offer tracks in digital forensics, malware analysis and red teaming specifically) rather than trying to master all four at once. This chapter's job was to remove the mystery from each; the depth comes next.

---

## 7. Quick revision sheet

### The four specialisms

| Specialism | Core question | Key tool from this chapter |
|------------|-----------------|------------------------------|
| **Malware analysis** | What does this file actually do? | Static: `strings`, YARA, VirusTotal. Dynamic: an isolated VM, a sandbox |
| **Digital forensics** | What happened here, provably? | Autopsy/Sleuth Kit (disk), Volatility 3 (memory) |
| **Threat intelligence** | Who is doing this, and how do they usually operate? | MITRE ATT&CK, the Pyramid of Pain, STIX/MISP |
| **Red/Purple Team** | Can we prove it, and did our detection catch it? | A defined objective, ATT&CK techniques, a Blue Team watching live |

### Commands

| Task | Command |
|------|---------|
| **Identify a file's type** | `file suspicious.exe` |
| **Pull readable text from a binary** | `strings suspicious.exe` |
| **Hash a file for lookup** | `sha256sum suspicious.exe` |
| **Run a YARA rule** | `yara rule.yar suspicious.exe` |
| **Forensic image a disk** | `sudo dd if=/dev/sdb of=evidence.img bs=4M status=progress` |
| **List all files, including deleted, in an image** | `fls -r evidence.img` |
| **List processes from a memory image** | `vol -f memory.raw windows.pslist` |
| **Network connections from a memory image** | `vol -f memory.raw windows.netscan` |

### One-line summaries

- **Static analysis is safe; dynamic analysis needs a real, isolated, snapshotted VM, every time.**
- **Chain of custody: work from a copy, hash both, document everything.** Your findings are only as strong as this discipline.
- **The Pyramid of Pain:** hashes and IPs are cheap for an attacker to change; TTPs are not. Detect as high up the pyramid as you can.
- **Volatility 3, not 2.** Version 2 was deprecated in 2025; use `vol -f file plugin.name` syntax.
- **A Red Team result is only as useful as the record of what detection did or didn't catch it.** Purple Team makes that record immediate and actionable.

---

## 8. Self-check quiz

Answer without looking back, then open the key.

1. What is the key difference between static and dynamic malware analysis?
2. Why must a sandbox or analysis VM always be reverted from a snapshot after running a real sample, rather than "cleaned up" by hand?
3. In digital forensics, why do you hash both the original evidence and the forensic image you create from it?
4. Why can a deleted file often still be recovered from a disk image?
5. Why is memory acquisition typically done before a compromised system is powered off?
6. Put these in order from least to most valuable for long-term detection, according to the Pyramid of Pain: TTPs, IP addresses, file hashes.
7. What is the main practical difference between a Red Team engagement and a standard penetration test?
8. What makes a Purple Team session different from a Red Team engagement?
9. Why is Volatility 3's syntax (`vol -f file plugin.name`) worth knowing specifically, rather than assuming it works like Volatility 2?
10. A SOC analyst finds a file hash on VirusTotal with zero detections from any antivirus engine. Does that prove the file is safe? Explain.

<details>
<summary>Show answer key</summary>

1. Static analysis examines a file without ever executing it (strings, hashes, structure); dynamic analysis actually runs the file in a controlled environment and observes its real behaviour.
2. Manual cleanup can easily miss subtle changes (registry entries, dropped files, scheduled tasks) that real malware makes; a snapshot revert guarantees the VM returns to an exactly known, clean state every time.
3. Matching hashes prove the image is a bit-for-bit faithful copy of the original, which is essential for the analysis to be considered sound and defensible later.
4. Deletion usually only removes the file system's pointer/reference to the data, not the underlying data itself, which can remain recoverable until that disk space is overwritten by something else.
5. RAM is the most volatile form of evidence and is lost the instant a system loses power, so it must be captured first if memory-resident evidence (running processes, network connections, in-memory-only malware) matters to the investigation.
6. Least to most valuable: file hashes, IP addresses, TTPs.
7. A Red Team engagement specifically and primarily tests an organisation's detection and response capability against a realistic adversary, usually without defenders being told in advance, whereas a standard penetration test is typically broader in scope and focused on finding exploitable flaws rather than testing detection itself.
8. A Purple Team session is done collaboratively and openly: the Red side executes a technique while the Blue side watches live, and detection gaps are fixed and immediately retested together, rather than only being reported afterward.
9. Volatility 2 was deprecated in 2025 and has different command syntax (requiring a manually specified profile); Volatility 3 auto-detects the operating system and uses a different plugin-based command structure, so instructions written for Volatility 2 will not work unchanged.
10. No. Zero detections can mean the file is genuinely benign, or that it is new/modified enough that no antivirus signature yet recognises it; a clean VirusTotal result is one useful data point, not proof of safety, and should be combined with behavioural analysis (section 2) and context (where the file came from, what it was doing) before a final judgement.

</details>

---

## 9. Finishing the roadmap

Twelve chapters ago, this book started from a picture of a roadmap and the words "lets start with networking." Every chapter since has built on the one before it: the network carried the operating system's traffic, the operating system ran the code, the code served the web pages, the web pages had flaws, the flaws had severities, the severities got exploited, the exploitation left packets, the packets moved to the cloud, the cloud needed watching, the watching needed a process, and that process eventually needs someone who can open a malicious file, image a disk, or know who is likely on the other end.

None of these twelve chapters makes you finished. Each one is a door into a much deeper room, and the labs throughout this book were written to be the first few steps through each door, not the whole hallway. The real next steps are the ones repeated at the end of every chapter: run the labs on a VM you own, write up what you did honestly including what didn't work, and keep doing that on TryHackMe, Hack The Box, and in your own projects, long after this book stops being the thing teaching you something new.

[Back to roadmap](../README.md) | [Previous: Chapter 11 Blue Team / SOC](../11-blue-team-soc/README.md)
