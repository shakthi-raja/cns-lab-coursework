# The Suspicious Connection

## Challenge information

**Description**

A university security team noticed unusual network activity from one of its internal computers, flagged outside teaching hours. No one has logged in to the machine to confirm what happened -  participants are given only the network logs recorded that night and must work out which workstation was compromised, what it was doing, and what information left the network.

**Provided file(s)**

- `a470f565-9fb7-4830-b3d7-558f3a320280.pcap`

## Flag

```text
isfcr{65e7bd03a945}
```

## Executive summary

The capture contains three small conversations. Two are decoy TCP/8080 and UDP/5353 exchanges. The meaningful activity is a Telnet connection initiated by `198.51.100.228:52174` to `203.0.113.92:23`. The server-side stream sends several Base64 strings. Decoding them in order reveals a guest login banner, session checks, and finally the flag.

## Traffic inventory

| Source | Destination | Protocol | Interpretation |
|---|---|---|---|
| `192.0.2.105:45473` | `203.0.113.153:8080` | TCP | Base64 decoys, including `isfcr{N0T_TH1S_ON3}` |
| `198.51.100.49:55270` | `198.51.100.214:5353` | UDP | More Base64 “keep searching” decoys |
| `198.51.100.228:52174` | `203.0.113.92:23` | Telnet/TCP | Suspicious external connection and genuine data |

The compromised workstation is the Telnet client `198.51.100.228`. It connects to the external endpoint `203.0.113.92` on TCP/23.

## Decoding the Telnet stream

The server sends these Base64 values:

```text
bG9naW46IGd1ZXN0
V2VsY29tZSB0byB0aGUgbGFiIHN3aXRjaA==
Y2hlY2tpbmcgc2Vzc2lvbiBpbnRlZ3JpdHk=
b25lIG1vcmUgdGhpbmcgdG8gY2hlY2s=
aXNmY3J7NjVlN2JkMDNhOTQ1fQ==
```

They decode to:

```text
login: guest
Welcome to the lab switch
checking session integrity
one more thing to check
isfcr{65e7bd03a945}
```

## Manual solution in Wireshark

1. Open the PCAP and choose **Statistics → Conversations → TCP**.
2. Notice the conversation involving destination port 23.
3. Apply:

   ```text
   tcp.port == 23
   ```

4. Right-click a packet and select **Follow → TCP Stream**.
5. Set **Show data as** to ASCII. Copy each printable Base64 line.
6. Decode each line with CyberChef’s **From Base64** operation or:

   ```bash
   echo 'aXNmY3J7NjVlN2JkMDNhOTQ1fQ==' | base64 -d
   ```

7. The TCP/8080 conversation also contains a flag-looking value, but it decodes to `isfcr{N0T_TH1S_ON3}` and is explicitly a decoy.

## Useful filters

```text
# Telnet conversation
tcp.port == 23

# Payload-bearing Telnet packets
tcp.port == 23 && tcp.len > 0

# Compare the decoy stream
tcp.port == 8080 && tcp.len > 0
```

## TShark alternative

```bash
tshark -r a470f565-9fb7-4830-b3d7-558f3a320280.pcap \
  -Y 'tcp.port == 23 && tcp.len > 0' \
  -T fields -e frame.number -e ip.src -e ip.dst -e tcp.payload
```

## Conclusion

The abnormal after-hours connection is outbound Telnet from `198.51.100.228` to `203.0.113.92`. The meaningful information in that session is Base64-wrapped and culminates in the genuine flag.
