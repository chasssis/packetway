// Expert analysis knowledge base — explains WHY a Threat Monitor alert fired,
// the risk it represents, the attacks associated with it, and what to do.
// Used instantly offline; the backend may override with a live Claude API
// write-up when ANTHROPIC_API_KEY is configured (see net/explain).

// service-specific context for "sensitive service access" alerts
const SERVICES = {
  Telnet: {
    note: "Telnet carries credentials and session data in cleartext.",
    attacks: "Credential sniffing on the wire, session hijacking, and brute-force login. Telnet has no transport encryption and should be considered obsolete.",
    fix: "Disable Telnet entirely and use SSH. If a device only speaks Telnet, isolate it on a management VLAN with strict ACLs.",
  },
  SSH: {
    note: "SSH is legitimate for admin, but is a prime brute-force and credential-stuffing target.",
    attacks: "Password brute-forcing, credential stuffing, and exploitation of weak/old SSH daemons. Compromise yields a remote shell.",
    fix: "Enforce key-based auth, disable password login and root login, rate-limit with fail2ban, and restrict source IPs.",
  },
  RDP: {
    note: "RDP exposes a full interactive Windows desktop.",
    attacks: "Brute-force/credential stuffing, BlueKeep (CVE-2019-0708) wormable RCE, and a top initial-access vector for ransomware crews.",
    fix: "Never expose RDP to the internet. Put it behind a VPN/RD Gateway, require MFA and Network Level Authentication, and patch.",
  },
  SMB: {
    note: "SMB shares files and is a classic lateral-movement channel.",
    attacks: "EternalBlue (MS17-010, used by WannaCry/NotPetya), SMB relay, and null-session enumeration of shares and users.",
    fix: "Block SMB (139/445) at the perimeter, disable SMBv1, patch MS17-010, and require signing. Segment file servers.",
  },
  NetBIOS: {
    note: "NetBIOS name service leaks host and user information on the LAN.",
    attacks: "Host/user enumeration, NBT-NS/LLMNR poisoning to capture NetNTLM hashes, then offline cracking or relay.",
    fix: "Disable NetBIOS over TCP/IP and LLMNR where possible; enable SMB signing to defeat relay.",
  },
  "MS-RPC": {
    note: "MS-RPC (135) underpins many Windows services and DCOM.",
    attacks: "Endpoint mapper enumeration and a long history of RPC RCE bugs (e.g. PrintNightmare, DCOM abuse).",
    fix: "Restrict 135 at the firewall, patch promptly, and limit RPC to trusted management hosts.",
  },
  VNC: {
    note: "VNC is remote desktop that is frequently deployed with weak or no authentication.",
    attacks: "Unauthenticated access, 8-char password truncation in legacy VNC, and brute force to full desktop control.",
    fix: "Tunnel VNC over SSH/VPN, set strong unique passwords, and never expose it directly.",
  },
  MSSQL: { note: "Microsoft SQL Server database port.", attacks: "Brute force of 'sa', xp_cmdshell command execution, and data theft from an exposed instance.", fix: "Keep databases off the public internet, use strong auth, disable xp_cmdshell, and restrict by source IP." },
  MySQL: { note: "MySQL database port.", attacks: "Credential brute force, abuse of weak grants, and bulk data exfiltration from an exposed instance.", fix: "Bind to localhost/private nets only, enforce strong credentials, and firewall the port." },
  PostgreSQL: { note: "PostgreSQL database port.", attacks: "Brute force, abuse of overly broad roles, and COPY-based command execution or data theft.", fix: "Restrict listen_addresses and pg_hba.conf, require TLS, and keep it off the public internet." },
  Redis: { note: "Redis often ships with NO authentication by default.", attacks: "Unauthenticated access, writing SSH keys/cron jobs via CONFIG SET for RCE, and full data dump.", fix: "Enable requirepass/ACLs, bind to localhost, enable protected-mode, and never expose it." },
  MongoDB: { note: "MongoDB has historically shipped open to the network with no auth.", attacks: "Unauthenticated reads/writes, mass 'ransom' database wipes, and data exfiltration.", fix: "Enable authentication and authorization, bind to private interfaces, and firewall the port." },
  FTP: { note: "FTP sends credentials and files in cleartext.", attacks: "Credential sniffing, anonymous-access data leaks, and bounce attacks.", fix: "Replace with SFTP/FTPS, disable anonymous access, and restrict source IPs." },
};

const sevWord = (s) => (s === "high" ? "HIGH" : s === "med" ? "MEDIUM" : "LOW");

export function explainLocal(alert) {
  const m = alert.meta || {};
  const sections = [];
  const S = (h, body) => sections.push({ h, body });

  switch (alert.kind) {
    case "service": {
      const svc = SERVICES[m.service] || { note: "", attacks: "Unauthorized access and exploitation of the exposed service.", fix: "Restrict access and patch the service." };
      S("What happened", `A TCP connection was made to ${m.dst}:${m.port}, the ${m.service} service${m.flags ? ` (flags ${m.flags})` : ""}, from ${m.src}.`);
      S("Why it's flagged", `${m.service} is a sensitive remote-access/administration service. ${svc.note} Traffic to it from unexpected sources is a common sign of reconnaissance or an attempted intrusion.`);
      S("Risk", `If reachable and weakly secured, an attacker can gain a foothold on ${m.dst} and pivot deeper into the network.`);
      S("Associated attacks", svc.attacks);
      S("Recommended action", svc.fix);
      break;
    }
    case "portscan": {
      S("What happened", `Host ${m.src} sent SYN packets to ${m.ports} different ports in under 4 seconds.`);
      S("Why it's flagged", "Touching many ports rapidly is the signature of a port scan — an attacker mapping which services are open before choosing an exploit. Legitimate clients talk to one or a few ports, not dozens.");
      S("Risk", "Scanning is the reconnaissance phase of an attack. It reveals your attack surface (open services, versions) and almost always precedes targeted exploitation.");
      S("Associated attacks", "Nmap/masscan sweeps, service-version fingerprinting, and automated 'scan-then-exploit' worms and botnets.");
      S("Recommended action", `Identify ${m.src}; if external, block it at the firewall. Ensure only required ports are open, enable scan detection/rate-limiting (e.g. IDS/IPS, fail2ban), and review what the scan could have discovered.`);
      break;
    }
    case "synflood": {
      S("What happened", `${m.count} TCP SYN packets were seen in a 3-second window without completing handshakes.`);
      S("Why it's flagged", "A flood of half-open connections is the hallmark of a SYN flood — the connection table fills with embryonic sessions that never finish.");
      S("Risk", "Denial of service: legitimate users can't connect once the backlog is exhausted. May also be cover noise for another attack.");
      S("Associated attacks", "Volumetric/protocol DDoS, SYN-flood DoS, and spoofed-source amplification.");
      S("Recommended action", "Enable SYN cookies, tune backlog and timeouts, deploy rate-limiting/upstream DDoS protection, and identify whether sources are spoofed.");
      break;
    }
    case "exfil": {
      // live capture only knows the flow passed 1 MB; the simulator fakes a size
      S("What happened", `A large outbound transfer of ${m.mb ? `~${m.mb} MB` : "over 1 MB"} left the network to ${m.dst}${m.port ? `:${m.port}` : ""} from ${m.src}.`);
      S("Why it's flagged", "Big internal→external transfers to an unfamiliar host can indicate data exfiltration — the goal of most breaches. The size and outbound direction are the tell.");
      S("Risk", "Loss of sensitive data (credentials, PII, source code, customer data), with regulatory and reputational fallout.");
      S("Associated attacks", "Post-compromise data theft, double-extortion ransomware staging, and C2-driven exfil over HTTPS/DNS/cloud storage.");
      S("Recommended action", `Verify the transfer is expected. Investigate ${m.dst}'s reputation, inspect what ${m.src} sent, apply DLP/egress filtering, and isolate the host if unconfirmed.`);
      break;
    }
    case "dns": {
      S("What happened", `Host ${m.src} issued ${m.count} DNS lookups in 5 seconds — well above normal.`);
      S("Why it's flagged", "Abnormally high DNS volume, especially with long/random names, is a classic sign of DNS tunneling — smuggling data or C2 traffic inside DNS queries, which firewalls often allow.");
      S("Risk", "Covert command-and-control and data exfiltration that bypasses egress controls because DNS is rarely blocked.");
      S("Associated attacks", "DNS tunneling (iodine, dnscat2), malware C2 beaconing, and domain-generation-algorithm (DGA) lookups.");
      S("Recommended action", "Inspect the queried names, route DNS through a filtering resolver with tunneling detection, rate-limit, and block known-bad domains.");
      break;
    }
    case "icmpflood": {
      S("What happened", `${m.count} ICMP packets were seen in a 3-second window.`);
      S("Why it's flagged", "A burst of ICMP can be a ping flood (DoS) or covert ICMP tunneling hiding data in echo payloads.");
      S("Risk", "Bandwidth/resource exhaustion, or a stealth channel for data exfiltration and C2.");
      S("Associated attacks", "Ping flood / Smurf DoS, ICMP tunneling (e.g. icmpsh), and ping sweeps for host discovery.");
      S("Recommended action", "Rate-limit ICMP at the edge, inspect echo payload sizes, and block unsolicited ICMP from untrusted networks.");
      break;
    }
    case "fragflood": {
      S("What happened", `${m.count} fragmented packets arrived in a 4-second window.`);
      S("Why it's flagged", "Heavy fragmentation is unusual on healthy networks and is used to evade inspection or to crash/overwhelm a target during reassembly.");
      S("Risk", "IDS/firewall evasion (rules miss the split payload) and denial of service via reassembly bugs.");
      S("Associated attacks", "Teardrop and other fragmentation DoS, and fragmentation-based IDS evasion.");
      S("Recommended action", "Enable full packet reassembly at the firewall/IDS before inspection, drop overlapping/odd fragments, and patch the OS network stack.");
      break;
    }
    default:
      S("What happened", alert.detail || "Suspicious traffic was observed.");
      S("Recommended action", "Investigate the source and destination and confirm whether the activity is expected.");
  }

  return { source: "kb", title: alert.title, severity: sevWord(alert.severity), sections };
}
