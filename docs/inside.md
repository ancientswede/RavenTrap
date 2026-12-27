# Inside: notice a hacked device at home

[← Back to the README](../README.md)

The honeypot shows who attacks from the internet. Inside is about the other side: a hacked phone, camera or computer that looks around on your own network.

RavenTrap opens a few TCP ports that nothing at home has a reason to use. When a device connects, you get an alert. That is all it does: the connection is noted and closed at once. There is no login, no fake system and nothing to break into, so it is safe to run on your LAN. **Do not put the real honeypot there.**

## Turn it on

1. **Settings, Inside:** tick *Listen on this network* and save. The usual ports are 21 (FTP), 23 (Telnet), 445 (Windows file sharing), 3389 (Remote Desktop) and 5900 (VNC). Leave out ports the machine uses itself, such as 22.
2. **Ports below 1024 need one more permission.** RavenTrap runs without any special rights. The page shows the command to run once as root:

   ```bash
   mkdir -p /etc/systemd/system/huginn.service.d
   printf '[Service]\nAmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n' > /etc/systemd/system/huginn.service.d/inside.conf
   systemctl daemon-reload && systemctl restart huginn
   ```

   It only allows low ports, and it stays through updates. To take it back: delete that file, then `systemctl daemon-reload && systemctl restart huginn`.
3. **Try it:** open `http://<RavenTrap>:5900` on your phone. The page fails, and the phone shows up under **Inside** in the menu.

In Docker, uncomment the ports in `docker-compose.yml`. The command above is not needed. Check that the page shows the device's own address and not Docker's (172.x): with some setups (rootless Docker, Docker Desktop) every device looks like the same one.

## Alerts

They go to the same ntfy topic as the rest.

- One message at the first connection, then at most one an hour for the same device.
- One more, with the highest priority, when the device turns out to try three ports or more: that is a scan.
- Your own scanners (nmap, Pi.Alert, a vulnerability scanner) show up too. Click **Known, no alerts**. They are still counted. If another machine takes over that address, it is treated as a new device (when RavenTrap can see hardware addresses, which is only on its own network).

## What it does not see

- Only what reaches RavenTrap's own address: devices on the same network, and other networks that your router lets through to it.
- Half-open scans (`nmap -sS`): they never complete the connection. Leaving them out also means the source address is always real.
- A device that attacks something else and never touches RavenTrap.
- More than 2000 addresses at once: the ones that were quiet longest make room, and RavenTrap warns when there is none.

It is a tripwire, not a guarantee. Silence means nobody touched it.

## What is kept

Address, hardware address, port, number of connections and time, for 90 days (or `HUGINN_RETENTION_DAYS` if that is shorter). Known devices and their names stay until you forget them. It is kept apart from the attackers: never on blocklists, in lookups, abuse reports, exports or statistics. An address from the internet on this page means your router forwards a port to RavenTrap: remove that forward.

`HUGINN_INSIDE_BIND` sets another address to listen on than `HUGINN_BIND`, for example when the web page only listens on 127.0.0.1 behind a proxy.
