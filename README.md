# Computer Network Security Coursework

![Linux](https://img.shields.io/badge/Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black)
![Docker](https://img.shields.io/badge/Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white)
![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![C](https://img.shields.io/badge/C-A8B9CC?style=for-the-badge&logo=c&logoColor=black)
![Wireshark](https://img.shields.io/badge/Wireshark-1679A7?style=for-the-badge&logo=wireshark&logoColor=white)
![Snort](https://img.shields.io/badge/Snort_IDS%2FIPS-E32929?style=for-the-badge&logoColor=white)

Fifth-semester coursework for Computer Network Security (UE24CS343AB6) at PES University. The labs cover packet capture, protocol security, firewalls, tunneling, and intrusion detection. The capture-the-flag exercises apply network forensics techniques to recorded traffic.

---

## Course Curriculum & Repository Structure

```text
cns-lab-coursework/
├── labs/   # Ten lab exercises, source code, and SEED environment guides
└── ctf/    # Network forensics challenges and hackathon writeups
```

---

### 1. Security Laboratory Experiments (`labs/`)

| Module | Topic | Lab Coverage |
| :--- | :--- | :--- |
| **[lab-01](labs/lab-01/)** | **Packet Capture with Python** | Use Scapy to inspect IP, ICMP, and TCP packets, apply capture filters, and compare ordinary and spoofed traffic in the lab. |
| **[lab-02](labs/lab-02/)** | **Packet Capture with C and libpcap** | Capture packets in C, inspect Ethernet and IP headers, and examine why plaintext protocols expose application data on the network. |
| **[lab-03](labs/lab-03/)** | **ARP and Local Network Security** | Compare normal ARP resolution with the effects of cache poisoning on host mappings and traffic flow. |
| **[lab-04](labs/lab-04/)** | **TCP Attacks and Countermeasures** | Study how SYN flooding and forged traffic affect TCP connections. Compare server behavior with SYN cookies enabled and disabled. |
| **[lab-05](labs/lab-05/)** | **Local DNS Security** | Inspect BIND resolver behavior, DNS caching, and how forged replies can affect name resolution. |
| **[lab-06](labs/lab-06/)** | **Remote DNS Cache Poisoning** | Study the Kaminsky case to understand why DNS response validation and resolver defenses matter. |
| **[lab-07](labs/lab-07/)** | **Packet Filtering with Netfilter** | Use C kernel modules to observe where packets pass through Netfilter. Compare filtering at the kernel hooks with stateful rules in iptables. |
| **[lab-08](labs/lab-08/)** | **SSH Forwarding and Firewall Policy** | Compare static and dynamic port forwarding and examine how tunneled traffic affects the visibility of a firewall. |
| **[lab-09](labs/lab-09/)** | **VPN Tunneling** | Use Linux TUN interfaces to study packet encapsulation and observe packet flow across a VPN client and server. |
| **[lab-10](labs/lab-10/)** | **MAVLink Honeypot and Snort** | Use a low-interaction MAVLink decoy to collect observations, correlate honeypot logs with Snort alerts, and compare detection with inline prevention. |

---

### 2. Capture The Flag Challenges (`ctf/`)

The network forensics challenges pair a brief with a packet capture and a writeup.

#### CTF 01: Network Forensics Challenge Pack (`ctf/ctf-01/`)

- Examine repeated ICMP traffic for unusual payloads. [Ping and a Prayer](ctf/ctf-01/ping-and-a-prayer/)
- Trace a pattern through a noisy packet capture. [The Pilgrim’s Trace](ctf/ctf-01/the-pilgrim-s-trace/)
- Identify a relevant conversation and reconstruct it from the capture. [A Needle in a Haystack](ctf/ctf-01/a-needle-in-a-haystack/)
- Use the timing of network activity to investigate a compromised workstation. [Dead Air](ctf/ctf-01/dead-air/)
- Analyze a sequence of nested payloads and encodings. [Dr. Sheldon Cooper’s Fun with Flags](ctf/ctf-01/dr-sheldon-cooper-s-fun-with-flags-the-lost-episode/)
- Correlate network evidence to investigate data exfiltration. [Operation Pale Horizon](ctf/ctf-01/operation-pale-horizon/)
- Follow a trail of clues across captured TCP payloads. [A Needle in a Needle Factory](ctf/ctf-01/a-needle-in-a-needle-factory/)
- Reconstruct a suspected intrusion and examine anomalous DNS traffic. [Operation Shadow DNS](ctf/ctf-01/operation-shadow-dns/)
- Identify a compromised workstation and reconstruct its suspicious connections. [The Suspicious Connection](ctf/ctf-01/the-suspicious-connection/)
- Compare unusual UDP traffic with the behavior of the supplied client. [Phantom Lookup](ctf/ctf-01/phantom-lookup/)

#### CTF Hackathon Solutions (`ctf/ctf-hackathon/`)

The hackathon writeups cover web security, reverse engineering, binary analysis, and network forensics. [Hackathon writeups](ctf/ctf-hackathon/)

---

## Tooling & Environments

- The **lab environment** uses a SEED Labs Ubuntu VM with Docker Compose.
- **Packet capture and analysis** use Wireshark, tcpdump, Scapy, and libpcap.
- **Filtering and intrusion detection** use Linux iptables, Netfilter, and Snort.
- The labs cover **ARP, IP, ICMP, TCP, UDP, DNS with BIND, SSH, and MAVLink**.

---

## Setup & Execution

### 1. Preparing a Lab Environment (Docker Compose)

Use the VM setup guide for your platform. [Apple Silicon](labs/lab-set-up-apple-silicon/) · [Windows and Linux](labs/lab-set-up-windows-linux/)

From the repository root in the lab VM, extract the Lab 07 topology and validate its Compose configuration.

```bash
cd labs/lab-07
unzip labsetup.zip
cd Labsetup
docker compose config --quiet
```

### 2. Reviewing Packet Captures (CTF 01)

Open a supplied `.pcap` file in Wireshark. The challenge brief identifies the activity to investigate. [Network forensics challenges](ctf/ctf-01/)

### 3. Compiling the C Packet Capture Example (Lab 02)

With GCC and the libpcap development headers installed, compile the packet capture example from the repository root.

```bash
cd labs/lab-02/codes
gcc -o sniffer task_02_01_a.c -lpcap
```

### 4. Checking Snort Configuration (Lab 10)

After installing Snort in the lab VM and including the applicable Lab 10 rules in its configuration, check that Snort can load the configuration. [Lab 10 rules](labs/lab-10/snort/)

```bash
sudo snort -T -c /etc/snort/snort.conf -i lo
```

---

## License

This repository is licensed under the [MIT License](LICENSE).
