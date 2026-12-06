# Firewall log (optional)

[← Back to the README](../README.md)

Your router already blocks most of what reaches your public address. With the firewall log on, it tells RavenTrap about it: who knocked on which closed port, and when. You see the scanners that never reach the honeypot, which ports they want, and which of them also tried the honeypot.

RavenTrap keeps only the address, the protocol, the port and the time, counted per address, day and port. Nothing else from the log line is stored. Addresses on your own network (LAN) are skipped.

## How it works

1. Your router sends its log by **syslog over UDP** to the RavenTrap machine. Almost every router and firewall can do this.
2. RavenTrap reads lines only from the **allowed senders** you list (your router's address). Syslog over UDP has no login, so without the list anyone on the network could send made-up lines.
3. Lines about **blocked** connections from the internet are counted. Lines about accepted traffic, port forwards, outgoing traffic, LAN addresses (or a UniFi zone other than External) and packets to broadcast or multicast addresses are skipped. When a line has both a rule code and a description, the rule code decides (UniFi `-D` is a block whatever `DESCR` says).

Understood formats:

| Format | Who sends it |
|---|---|
| iptables / nftables `LOG` (`IN=… SRC=… PROTO=… DPT=…`) | UniFi (USG, UDM, UCG and other gateways), EdgeRouter, OpenWrt, any Linux router, UFW |
| pf `filterlog` (BSD syslog and RFC 5424) | OPNsense, pfSense |
| RouterOS firewall log (`proto TCP (SYN), a:port->b:port`) | MikroTik |
| CEF (`CEF:0|…|src=… dpt=… proto=…`) | SIEM exports, for example newer UniFi versions |

If your router writes something else, Settings shows the last line it did not understand. Open an issue with that line (remove your own addresses first).

## Turn it on

1. In RavenTrap: **Settings, Firewall log**. Tick **Receive the firewall log**, keep UDP port `5514` (or choose another from 1024 up), enter your router's address under **Allowed senders**, and save.
2. On the router: send the firewall log by syslog (UDP) to the RavenTrap machine's address and that port, and turn on logging for the rule that blocks traffic from the internet (only that rule, or every accepted packet is sent too).
3. Back in Settings, **Listening** (shown once RavenTrap really listens on the port), **last line** and **last knock** show that it works, usually within a minute. If lines arrive from an address that is not on the list, Settings says which one.

The ports you see are the ones the router blocked, so port forwards to the honeypot do not show up here: those connections reach the honeypot instead.

## Router examples

The menus move between versions, so look for "remote syslog", "remote logging" or "SIEM".

**UniFi** (tested with Network 11 and a UXG Pro). CyberSecure, Traffic Logging: Activity Logging = **SIEM Server**, server = RavenTrap address, port `5514`, and tick **Debug Logs**. Then turn on syslog logging on the Block All policies (at least External to Gateway and External to Internal).

- Without Debug Logs, UniFi only sends its CEF events, and those leave out nearly all blocks from the internet: you see your own clients, not the knockers. Debug Logs makes the gateway send its own log, where every blocked packet is.
- Allow **both** addresses as senders: the controller (Cloud Key or console) sends the CEF events, the gateway sends its own log from its address on RavenTrap's network.
- Debug Logs also sends the gateway's other system messages. RavenTrap counts them as other events and skips them.

**OPNsense.** System, Settings, Logging, Remote: add a target (UDP, RavenTrap address, port `5514`) with the application **filter (filterlog)**. Make sure the default deny rule logs (Firewall, Settings, Advanced: log packets matched from the default block rules).

**pfSense.** Status, System Logs, Settings: tick **Enable Remote Logging**, enter `address:5514` and choose **Firewall Events**. The default deny rule logs by default.

**MikroTik RouterOS.**

```
/system logging action add name=raventrap target=remote remote=192.168.1.20 remote-port=5514
/system logging add topics=firewall action=raventrap
/ip firewall filter set [find where chain=input action=drop] log=yes log-prefix="drop-wan"
```

**OpenWrt.** Network, Firewall: enable **Enable logging on this zone** for the wan zone. Then System, System, Logging: **External system log server** = RavenTrap address, port `5514`, protocol UDP.

**Linux with nftables.** Add `log prefix "drop-wan: "` before the drop in your input chain, and forward kernel messages with rsyslog:

```
# /etc/rsyslog.d/raventrap.conf
:msg, contains, "drop-wan: " @192.168.1.20:5514
```

## Settings

| Setting | Default | Meaning |
|---|---|---|
| Receive the firewall log | off | Listen for syslog on the UDP port below |
| UDP port | `5514` | 1024 to 65535. Port 514 needs root, which RavenTrap does not have |
| Allowed senders | – | Your router's address, or a small network. Required |
| Keep for | 90 days | Then the counts are removed (never longer than `HUGINN_RETENTION_DAYS`) |
| Put addresses that only knocked on the blocklist | off | With at least 5, 20, 100 or 1,000 knocks within the blocklist period. Off by default: a blocked packet is not proof of an attack, and its source address can be forged |

Starting values before Settings is saved the first time: `HUGINN_FWLOG_PORT` and `HUGINN_FWLOG_SENDERS` (both set turns it on) and `HUGINN_FWLOG_DAYS`. `HUGINN_FWLOG_BIND` listens on another address than the web page (`HUGINN_BIND`).

## Where it shows

- **Campaigns, Firewall:** the most knocked ports and the addresses that knocked most in the last 7 days (whole UTC days: today and the 6 before, since the counts are kept per day). Addresses that also reached the honeypot link to their attacker page.
- **Attacker page:** a Firewall card with the ports that address knocked on. Those attackers get the tag `firewall` (a label only, it does not change the score).
- **JSON export** of an attacker: a `firewall` list.
- **Health:** when it is on but no line at all has come from an allowed sender for 6 hours, or the port cannot be opened, Account and `/healthz` list it as a collection problem, and ntfy tells you if you have that on.

## Limits

- At most 5,000 lines a second are read; more are counted as dropped. A home router sends far fewer.
- UDP only. TCP and TLS syslog are not supported.
- **Docker:** publish the port too, for example `- "5514:5514/udp"` under `ports:` in `docker-compose.yml`. If Settings then shows the Docker gateway (such as `172.17.0.1`) as the sender instead of your router, Docker's userland proxy is in the way: add that address as the allowed sender, or run with `network_mode: host`.
- On the RavenTrap machine, a local firewall (if you have one) must let UDP 5514 in from the router.
