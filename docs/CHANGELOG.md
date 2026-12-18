# Changelog

**v1.3**
- Packet capture function
- Add / remove `monitor capture ...` commands before and after the capture so they are not saved in the config.
- Save pcap on the flash. SFTP transfer of the pcap to the SFTP server. Deletion of the pcap from the flash after the successful sftp transfer, so that it doesn't consume flash space.
- Before the SFTP copy the router checks the server: `ping` and `telnet <ip> 22` (works when ICMP is blocked). If the server is not reachable the copy is not attempted; the router console output and a plain-language hint are written to the log.

**v1.2**
- Footer, Copy / Save / Clear buttons, optional SSH port
- Filter with calling *or* called number
- SSH host-key verification (trust on first use, change warning)
- Input whitelisting, password cleared after connect, idle timeout
- Thread-safe UI updates; Disconnect also resets the hostname

**v1.1** – initial version: connect, device info, raw trace, filtered trace, SIP trace.
