---
title: "Analysis of a fileless NemesIIS backdoor"
date: 2026-12-20 08:00:00 +0300
categories: [Malware Analysis]
tags: [nemesiis, iis, honeypot, dfir]
---

Since the world got hit with lots of CVEs and AI attacking everything facing the internet, I decided to set up a honeypot to see how fast I'd get hit. It amazed me: within minutes I got massive attacks and scans. But what got my attention the most was one request for NemesIIS (CVE-2026-142748), because it was not just checking my honeypot. The body contained a full backdoor as text, built to load straight into memory, not onto the disk. I pulled the backdoor out of the request and decompiled it. It has 16 commands. It can run commands, read and write files, get SYSTEM privileges, dump local password hashes and stored service passwords, take Kerberos tickets, and open a tunnel into the internal network.

It started with a scan of the honeypot. The scan came from 79.124.58[.]134 on 19 December at 13:22 UTC, a different IP than the attacker, but in the same network range.

![Figure 1 The detection request of the HEAD request](/assets/img/nemesiis/fig01.png)
_Figure 1 The detection request of the HEAD request_{: style="display:block;text-align:center"}

As shown in the picture the scan used the Nemesiis user-agent and that’s it one HEAD request to check the response header and to see what kind of server I was running, and the answer was IIS that was enough to start the next attack.

After almost four hours, on 19 December at 17:08 UTC, the attack arrived from a different server 79.124.49[.]62 with 12 requests in total and all looked the same but pointed at a different Windows folder as one of them showing below:

![Figure 2 one of the requests time is UTC+3](/assets/img/nemesiis/fig02.png)
_Figure 2 one of the requests time is UTC+3_{: style="display:block;text-align:center"}

The attacker doesn't know which Windows version I'm running, so the tool just tries them one after another until one works. When I decoded the URL, this is the code it was trying to inject:

![Figure 3 the URL before and after decoding](/assets/img/nemesiis/fig03.png)
_Figure 3 the URL before and after decoding_{: style="display:block;text-align:center"}

Two lines were enough to tell the server to take the body of this request and load it and this just the beginning it opens the door for the full backdoor. However, the IIS logs do not record the body of the request. You would see it in a WAF, and only if the body logging is enabled. I have the rest because my honeypot saves the full body.

Moving to the request body and what it contains it's divided into six steps, which come down to four layers:

![Figure 4 The request body step by step](/assets/img/nemesiis/fig04.png)
_Figure 4 The request body step by step_{: style="display:block;text-align:center"}

**Layer 1: a serialized .NET object.** This is the part the two injected lines load. It's a known trick: an object built so that loading it makes the server do something it shouldn't.

**Layer 2: a block of XAML.** Inside the object is some XAML, which is normally used for building Windows interfaces. Here it's used as a small script. It says: take this text, decode it, unzip it, and load the result.

**Layer 3: a long base64 string.** About 37,000 characters of it. Decoded, it's 27,887 bytes that begin with 1f 8b, the signature of a gzip file.

**Layer 4: the real payload.** After unzipping, I got 61,440 bytes that begin with MZ. That's a Windows program: a .NET DLL.

![Figure 5 Detect It Easy result for the DLL](/assets/img/nemesiis/fig05.png)
_Figure 5 Detect It Easy result for the DLL_{: style="display:block;text-align:center"}

None of this ever touches the disk on a real server. The DLL goes from the network straight into the web server's memory. No file to find, nothing for antivirus to scan on disk. When I checked the DLL's hash on VirusTotal on 19 December, it was unknown.

Now I have the juicy part, as they say. Before analyzing the DLL, I want to take a look at its strings to see what I'm dealing with, and since Detect It Easy showed it's a .NET file, I will use dnSpy to see the code.

The strings made it crystal clear what this DLL is capable of. By looking at the strings, you get the whole plan, starting with getting the system token, finding the boot key then dumping the local SAM hashes.

![Figure 6 Strings inside the DLL](/assets/img/nemesiis/fig06.png)
_Figure 6 Strings inside the DLL_{: style="display:block;text-align:center"}

How does it run? it's simple and clever. The exploit creates an object from a class called Check.

![Figure 7 Check class, decompiled in dnSpy.](/assets/img/nemesiis/fig07.png)
_Figure 7 Check class, decompiled in dnSpy._{: style="display:block;text-align:center"}

The code runs by itself. It takes the web request, runs the order inside it, and writes the result back to the attacker as if it were a normal page. If something fails, it reports the error to the attacker and ends there.

Now the DLL needs to know what to do. The first read loads the DLL and the second read is the DLL looking for its own order, and once Check starts, it reads the body again as showing in line 11 to find the STM2 in line 12, which is a label to tell the DLL where to start. The line after it is the order, written as “command\|argument”, and the tool splits it at the \| (lines 32 to 39). So, the DLL and the order arrive together in one request. Nothing is left on the server waiting for the next command.

![Figure 8 The Run method, decompiled in dnSpy](/assets/img/nemesiis/fig08.png)
_Figure 8 The Run method, decompiled in dnSpy_{: style="display:block;text-align:center"}

At the end of the Run function, the command and its argument are passed to another function called RunOp.

![Figure 9 passing the order to RunOp](/assets/img/nemesiis/fig09.png)
_Figure 9 passing the order to RunOp_{: style="display:block;text-align:center"}

Once the order is split Run passes it to RunOp and if anything goes south, the DLL tells the attacker which command failed and why

![Figure 10 the start of RunOp each if block is one command](/assets/img/nemesiis/fig10.png)
_Figure 10 the start of RunOp each if block is one command_{: style="display:block;text-align:center"}

Speaking of which, the function RunOp has many commands to run, 16 in total, such as dumping passwords, taking Kerberos tickets, and opening a tunnel into the internal network.

One of the functions is called DumpSam, and from the name you get the point. It opens the SAM in the registry, unlocks the key and goes through every local user, and decrypts the stored password hashes and prints them one per line. The attacker does not need to crack the hashes. They can be used in a pass-the-hash attack to log in to other machines.

![Figure 11 DumpSam Function](/assets/img/nemesiis/fig11.png)
_Figure 11 DumpSam Function_{: style="display:block;text-align:center"}

The web server should always run with low privileges. that is not enough to read the SAM, so the DLL has its own way to become System it uses a technique close to GodPotato which is a privilege escalation that abuses pipe impersonation.

![Figure 12 the DLL imports the Windows function for creating a named pipe.](/assets/img/nemesiis/fig12.png)
_Figure 12 the DLL imports the Windows function for creating a named pipe._{: style="display:block;text-align:center"}

I was asking myself how the connection goes back to the attacker. I found the answer when I was reading the RunOp function:

```text
Request → DLL loads → runs "socks" → answer → DLL gone
```

but the connection stays. It makes the server connect out to the attacker and leaves that connection open. It works like a backdoor. And it doesn't need the exploit anymore once it's open, so it stays until the web server restarts. That makes it a critical thing to check. Once the connection is up, the attacker can pass traffic through it into the internal network. The connection goes from the server outbound. And it runs in a background thread, which means it keeps going after the request that started it has ended.

![Figure 13 socks command in RunOp](/assets/img/nemesiis/fig13.png)
_Figure 13 socks command in RunOp_{: style="display:block;text-align:center"}

The one thing that made me excited about this request is that it carried one command, ping, to test my server, and with it I got the whole DLL. It’s like a prize. However, if my honeypot were a real IIS server the next request would be one of these commands and opening the backdoor.

After the analysis, I was curious about who sent this. So, I looked at the server the exploit came from 79.124.49[.]62. It shows a simple web page, written in Russian:

![Figure 14 The page on the server that sent the exploit](/assets/img/nemesiis/fig14.png)
_Figure 14 The page on the server that sent the exploit_{: style="display:block;text-align:center"}

Translated, it says:

> "This server performs research scanning of open TCP ports in the Russian segment of the internet. Scanning is limited to SYN requests. No exploitation or collection of personal data is performed."

The page says it only does research scanning. My CTI instinct says otherwise. This does not match what it did to my little honeypot. It sent a full exploit, and my honeypot is not in Russia. I searched Shodan for the title of the page, "swamp scan", and I found four servers showing the same page. Two out of the four touched my honeypot: one did the scan, and the other sent the exploit. I have not seen the other two in my logs but I’m linking them because they share the same page.

![Figure 15 Shodan results for swamp scan: four servers, one identical page.](/assets/img/nemesiis/fig15.png)
_Figure 15 Shodan results for "swamp scan": four servers, one identical page._{: style="display:block;text-align:center"}

So what should you do if you run IIS? First, patch. I know everyone says it and I hope everyone did it 😊. Check your IIS logs for URLs with /(X( and %E2%80%A8, or user agents that start with nemesiis-. If you find one with a 200, drop everything and investigate. Don't wait for your antivirus, because there is no file to find. Watch w3wp.exe instead. If it starts cmd.exe, reads the SAM registry keys or opens its own connections to the internet, something is wrong. If you find a hit, your passwords are gone, so reset them and restart IIS to cut any open tunnel.

**Timeline (all times UTC)**

| When | What happened |
|---|---|
| 29 Oct 2026, 22:55 | Notice page placed on the first server |
| 4 Nov 2026, 09:51 to 09:53 | Same page placed on three more servers |
| 19 Dec 2026, 13:22:22 | Scan: one HEAD request from `79.124.58[.]134` |
| 19 Dec 2026, 17:08:54 | Exploit: 12 POST requests from `79.124.49[.]62`, carrying the DLL and the order `ping` |

**Indicators**

| Type | Value |
|---|---|
| IP (scan) | `79.124.58[.]134` |
| IP (exploit) | `79.124.49[.]62` |
| IP (same page, not seen in my logs) | `79.124.62[.]10`, `79.124.40[.]142` |
| User agent (scan) | `nemesiis-iis-detect/1.0` |
| User agent (exploit) | `nemesiis-cve-2026-142748-poc` |
| URL pattern | `/(X(` with `%E2%80%A8` and `aspnet_webadmin` |
| DLL SHA-256 | `3c9932cc3675af629691c446f3b8cbcb95fc5096d4651023db3f477215a2c5f7` |
| DLL MD5 | `5208252e6aeab4b97358a788af0432a1` |
| Request body SHA-256 | `7e7eb4f65fbaed29d774418025b43b4eea2d79a8741066879929a6182fc396bf` |
| Command marker in the body | `STM2` |
| Named pipe | `nmsstage` |
| Shared memory and mutex | `nmsstage_diag`, `nmsstage_diag_mutex` |
| Tunnel TLS server name | `stage-rtr` |
| Tunnel greeting | `RTR-HELLO` |
