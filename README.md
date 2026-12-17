# CUBE VoIP Tracer

A small Python tool to pull **SIP call traces** and **Packet Captures** from a **Cisco UBE** over SSH, without typing CLI commands by hand. 

Connect to a device, read its basic info, then list voip trace cover-buffers, filter them by calling / called number, or open the SIP trace of a single call by its correlator #.

> Current version: **v1.3**

## Features

- SSH login with IP/FQDN (optional port), username and password
- Device info after login: device type, IOS XE version, hostname, uptime
- Colour-coded status line, buttons enabled only when they make sense

### VoIP call tracing

- **show voip trace cover-buffers** – full raw output,
- **List Filtered Trace** – filter by calling number, called number, or both,
- **SIP Trace** – filter by correlator and show SIP messaging for a specific call,
- Copy / Save as `.txt` / Clear for the output.

### Packet capture

- Start/Stop a packet capture on an available up/up interface,
- Set SFTP server IP address and username/password for SFTP transfer,
- Remove the configuration after the packet capture and the transfer are successful,
- Print logging of every step.


## Security

To report a vulnerability see [docs/SECURITY.md](docs/SECURITY.md).

| Area | What the tool does |
|---|---|
| SSH host keys | Trust on first use: the SHA256 fingerprint is shown on the first connect. A **changed** key triggers a warning dialog. Netmiko runs in strict mode, so keys you have not trusted are refused. Trusted keys live in `%USERPROFILE%\.cube_voip_tracer\known_hosts` (delete a line to reset a device). |
| Command injection | Host, username, calling, called and correlator are checked against character whitelists before anything reaches the device CLI (no `\|`, `;`, `?`, newlines, …). |
| Password handling | The password field is cleared on *Connect*; the password is never stored or logged. After a failed login you re-type it. |
| Idle timeout | Auto-disconnect after 15 minutes of inactivity (`IDLE_TIMEOUT_MS`). |
| Threading | Worker threads never touch Tk widgets (queue + main thread), which avoids random hangs. |

The VoIP tracing part only reads (`show …` commands plus `terminal length 0`). The packet capture part also runs `monitor capture …` (privileged EXEC, no configuration mode), writes the pcap to `flash:` and deletes it again after the SFTP transfer. Every capture setting it adds is removed afterwards, also when something fails or on **Reset**.

## Requirements

- Source can run on every machine with a Python 3.10+ / Tkinter installation (developed on 3.13).
- Can be compiled to run on Windows 10/11 or Linux/macOS machines.
- A Cisco UBE / router reachable via SSH with a user allowed to run `show voip trace …` (privilege level 15 or an equivalent role), and `monitor capture …` commands.

## Quick start (from source)

```powershell
python -m venv venv
venv\Scripts\Activate.ps1
pip install -r requirements.txt
python cube_voip_tracer_v1.3.py
```

## Build the Windows executable

```powershell
pip install pyinstaller
pyinstaller --name "CUBE VoIP Tracer, v1.3" --onefile --windowed --icon="app_icon.ico" --add-data "app_icon.ico;." cube_voip_tracer_v1.3.py
```

The result is an `dist\` .exe (about 18 MB, no Python needed on the target PC).

## Usage

1. Enter **IP/FQDN** (and port if not 22), **Username** and **Password**, click **Connect**.
2. On the first connection to a device, compare the fingerprint with the device (`show ip ssh`) or your inventory and click **Trust & continue**.

### VoIP call tracing

3. Use **show voip trace cover-buffers** for everything, or:
   - fill **Calling number** and/or **Called number** → **List Filtered Trace**
   - fill **Correlator** → **SIP Trace**
4. Copy or save the output with the buttons above the text area.

### Packet capture

Alternatively:
3. Click on the **Available Inf for PCAP** tab,
4. Select an available for packet capture interface,
5. Click **Capture now!** to start the pcap and then **Stop capture!** to stop it after reproducing your issue,
6. At any time you can **reset** the pcap, and remove the configuration on the router completely,
7. Set the SFTP server **ip address** / **username** / **password**,
8. Click **Copy to SFTP!** to transfer the pcap; it is then deleted from the router's flash.

### Customize

At the top of `.py`file:

- `FOOTER_TEXT` – name / contact line shown at the bottom of the window
- `IDLE_TIMEOUT_MS` – idle auto-disconnect time

## Tests

The tests run the core logic and the real GUI against a built-in mock Cisco SSH server (paramiko, no extra tools needed).

```powershell
venv\Scripts\python.exe tests\test_v13_core.py
venv\Scripts\python.exe tests\gui_smoke_v13.py
```

## Repository layout

```
cube_voip_tracer_v1.3.py   current Python/Tkinter tool
app_icon.ico               window / exe icon
requirements.txt           Python dependencies
docs/index.md, _config.yml  GitHub Pages site (Jekyll)
docs/CHANGELOG.md          version history
docs/SECURITY.md           how to report a vulnerability
tests/                     core tests, GUI smoke tests, mock Cisco SSH server (Python)
```

## Changelog

See [docs/CHANGELOG.md](docs/CHANGELOG.md).

## Disclaimer

Use only on devices you are authorized to access. Traces can contain phone numbers and other personal data – handle saved output accordingly. Provided as is, without warranty.

## License

[MIT](LICENSE) © 2026 Stefanos Stavropoulos
