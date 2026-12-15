# CUBE VoIP Tracer

A small Windows desktop tool (Python + Tkinter) to pull **VoIP call traces** from a **Cisco CUBE / UBE** over SSH, without typing CLI commands by hand.

Connect to a device, read its basic info, then list trace buffers, filter them by calling / called number, or open the SIP trace of a single call by its correlator.

> Current version: **v1.2** · file: [`cube_voip_tracer_v1.2.py`](cube_voip_tracer_v1.2.py)

## Features

- SSH login with IP/FQDN (optional port), username and password
- Device info after login: device type, IOS XE version, hostname, uptime
- **show voip trace cover-buffers** – full raw output
- **List Filtered Trace** – filter by calling number, called number, or both
  (`show voip trace cover-buffers | sec <calling>:<called>`; a `+` is escaped automatically)
- **SIP Trace** – `show voip trace correlator <id>`
- Copy / Save as `.txt` / Clear for the output
- Colour-coded status line, buttons enabled only when they make sense

## Security

| Area | What the tool does |
|---|---|
| SSH host keys | Trust on first use: the SHA256 fingerprint is shown on the first connect. A **changed** key triggers a warning dialog. Netmiko runs in strict mode, so keys you have not trusted are refused. Trusted keys live in `%USERPROFILE%\.cube_voip_tracer\known_hosts` (delete a line to reset a device). |
| Command injection | Host, username, calling, called and correlator are checked against character whitelists before anything reaches the device CLI (no `\|`, `;`, `?`, newlines, …). |
| Password handling | The password field is cleared on *Connect*; the password is never stored or logged. After a failed login you re-type it. |
| Idle timeout | Auto-disconnect after 15 minutes of inactivity (`IDLE_TIMEOUT_MS`). |
| Threading | Worker threads never touch Tk widgets (queue + main thread), which avoids random hangs. |

The tool only reads (`show …` commands plus `terminal length 0`). It does not enter configuration mode.

## Requirements

- Windows 10/11 (the source also runs on Linux/macOS with a Tk installation)
- Python 3.10+ (developed on 3.13)
- A CUBE / UBE reachable via SSH with a user allowed to run `show voip trace …` (privilege level 15 or an equivalent role)

## Quick start (from source)

```powershell
python -m venv venv
venv\Scripts\Activate.ps1
pip install -r requirements.txt
python cube_voip_tracer_v1.2.py
```

## Build the Windows executable

```powershell
pip install pyinstaller
pyinstaller --name "CUBE VoIP Tracer, v1.2" --onefile --windowed --icon="app_icon.ico" --add-data "app_icon.ico;." cube_voip_tracer_v1.2.py
```

The result is `dist\CUBE VoIP Tracer, v1.2.exe` (about 18 MB, no Python needed on the target PC).

## Usage

1. Enter **IP/FQDN** (and port if not 22), **Username** and **Password**, click **Connect**.
2. On the first connection to a device, compare the fingerprint with the device (`show ip ssh`) or your inventory and click **Trust & continue**.
3. Use **show voip trace cover-buffers** for everything, or:
   - fill **Calling number** and/or **Called number** → **List Filtered Trace**
   - fill **Correlator** → **SIP Trace**
4. Copy or save the output with the buttons above the text area.

### Customize

At the top of `cube_voip_tracer_v1.2.py`:

- `FOOTER_TEXT` – name / contact line shown at the bottom of the window
- `IDLE_TIMEOUT_MS` – idle auto-disconnect time

## Tests

The tests run the core logic and the real GUI against a built-in mock Cisco SSH server (paramiko, no extra tools needed).

```powershell
venv\Scripts\python.exe tests\test_v12_core.py
venv\Scripts\python.exe tests\gui_smoke.py
```

## Repository layout

```
cube_voip_tracer_v1.2.py   current Python/Tkinter tool
app_icon.ico               window / exe icon
requirements.txt           Python dependencies
tests/                     core tests, GUI smoke test, mock Cisco SSH server (Python)
```

## Changelog

**v1.2**
- Footer, Copy / Save / Clear buttons, optional SSH port
- Filter with calling *or* called number
- SSH host-key verification (trust on first use, change warning)
- Input whitelisting, password cleared after connect, idle timeout
- Thread-safe UI updates; Disconnect also resets the hostname

**v1.1** – initial version: connect, device info, raw trace, filtered trace, SIP trace.

## Disclaimer

Use only on devices you are authorized to access. Traces can contain phone numbers and other personal data – handle saved output accordingly. Provided as is, without warranty.

## License

[MIT](LICENSE) © 2026 Stefanos Stavropoulos
