---
title: CUBE VoIP Tracer
---

A small Python tool (Tkinter GUI) that connects to a **Cisco CUBE / UBE** over SSH and gives you
**SIP call traces** and **packet captures** with a few clicks.

[Download the latest release]({{ site.github.repository_url }}/releases/latest){: .btn }
[Source code & README]({{ site.github.repository_url }}){: .btn }

![CUBE VoIP Tracer main window]({{ "/images/main-window.png" | relative_url }})

## What it does

### VoIP call tracing
- Full `show voip trace cover-buffers` output
- Filter by calling number, called number, or both
- SIP trace of a single call by its correlator
- Copy / save the output as `.txt`

### Packet capture
- Lists the GigabitEthernet interfaces that are up/up and have an IP, with their description
- Starts `monitor capture` on the interfaces you tick and shows the capture status live
- Stops the capture, exports the pcap to flash and copies it to your SFTP server
- Removes every capture setting and the pcap from the router afterwards - also when something fails, or on **Reset**
- Logs every step

![Packet capture running]({{ "/images/packet-capture.png" | relative_url }})

After **Stop capture!** the pcap is exported to flash and you enter your SFTP server details for the transfer:

![Stopped capture, SFTP details]({{ "/images/sftp-transfer.png" | relative_url }})

## Quick start

1. Start the app (the `.exe` from the release, or `python cube_voip_tracer_v1.3.py`).
2. Enter IP/FQDN, username and password, click **Connect**. On the first connection compare the SSH fingerprint
   with the device (`show ip ssh`) and click **Trust & continue**.
3. Use the **VoIP Call Tracing** tab, or the **Available Inf for PCAP** tab for a packet capture.

## Security

SSH host keys are verified (trust on first use), everything typed in is checked against character whitelists
before it reaches the device CLI, and passwords are never stored or logged.
Details are in the [README]({{ site.github.repository_url }}#security).
To report a vulnerability read the [security policy](SECURITY.html).

## More

- [Changelog](CHANGELOG.html)
- [Security policy](SECURITY.html)
- [License]({{ site.github.repository_url }}/blob/main/LICENSE) (MIT)

*Use only on devices you are authorized to access. Traces can contain phone numbers and other personal data.*
