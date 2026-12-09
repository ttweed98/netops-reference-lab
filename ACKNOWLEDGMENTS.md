# Acknowledgments

This lab is built from public work by people and organizations who share what they know. Every design decision in `docs/` cites its source; this page credits them in one place.

## People

**Sif Baksh** — for the essays that shaped how this lab reads, changes and reports on the network:
- [Observability Is Not Monitoring: Turning Network State into Evidence](https://sifbaksh.com/blog/observability-is-not-monitoring-turning-network-state-into-evidence/): evidence carries its source, freshness and collection status; unknown or stale is never green; verify after every deploy.
- [Collector vs Executor: Reading the Network Is Not the Same as Changing It](https://sifbaksh.com/blog/collector-vs-executor-reading-network-not-same-as-changing-it/): the separate read path and write path.
- ["Source of Truth" Is Confusing Network Automation Teams](https://sifbaksh.com/blog/source-of-truth-intent-vs-operational-state-network-automation/): intent vs operational state, and drift as the gap between them.

**Christian Adell Querol** — for [*Designing Network Automation at Scale*](https://designingnetworkautomation.com/), free to read online, whose chapters on intent, the source of truth, execution, security and closed-loop automation guide the design of Phases 4 to 7; for his work on the NAF framework; and as a co-author of *Modern Network Observability* (below).

**Kirk Byers** — for the foundational libraries this lab's executor and collector stand on: he created [Netmiko](https://github.com/ktbyers/netmiko), co-authored [NAPALM](https://github.com/napalm-automation/napalm) and co-founded [Nornir](https://github.com/nornir-automation/nornir); and for his teaching at [pynet.twb-tech.com](https://pynet.twb-tech.com/), including [Netmiko and what constitutes done](https://pynet.twb-tech.com/blog/automation/netmiko-what-is-done.html).

**Ivan Pepelnjak** — for [ipSpace.net](https://www.ipspace.net/): his hub-and-spoke and DMVPN BGP design writing, which settled this lab's one-AS-per-site plan without overriding BGP loop prevention; his co-authorship of RFC 7454; and the [netlab](https://netlab.tools/) BGP labs, whose notes on TCP-AO in containers informed the MD5 deviation (DV-1 in `docs/03-bgp-design.md`).

**Narbik Kocharians** — for his BGP teaching: the BGP chapter of *CCIE Enterprise Infrastructure Foundation* (Cisco Press) and his BGP best-path video series. They are the method reference for this lab's prefix-list and route-map filtering and for its path-selection test between the two DC cores.

## Organizations

**Network to Code** — for Nautobot and its apps, and for the Golden Config documentation on [feature compliance](https://docs.nautobot.com/projects/golden-config/en/latest/user/app_feature_compliance/) and [config plans](https://docs.nautobot.com/projects/golden-config/en/latest/user/app_feature_config_plans/), and the blog post *A Journey in Golden Config*: one full intended config built from per-feature templates, compliance per feature, and single-feature changes through config plans (`docs/02-phase4-5-design.md` §4.14).

## Frameworks and standards

- Network Automation Forum, [NAF Framework](https://reference.networkautomation.forum/Framework/Framework/): the building blocks this lab is organized around
- NIST SP 800-81r3, [Secure Domain Name System (DNS) Deployment Guide](https://doi.org/10.6028/NIST.SP.800-81r3) (2026)
- NSA, *Network Infrastructure Security Guidance* (PP-22-0266)
- NSA, [*A Guide to Border Gateway Protocol (BGP) Best Practices*](https://media.defense.gov/2019/Jul/16/2002158110/-1/-1/0/CTR-GUIDE-TO-BORDER-GATEWAY-PROTOCOL-BEST-PRACTICES.PDF) (U/OO/202911-18)
- DISA Network Device Management STIG
- DISA Arista MLS EOS 4.x NDM STIG, V2R2; Router STIG, V2R2; L2S STIG, V2R3 (audit in `docs/04-stig-audit.md`)
- NIST SP 800-92, *Guide to Computer Security Log Management*; NIST SP 800-52r2 (TLS); NIST SP 800-57 (key sizes)
- NIST SP 800-53 Rev. 5, CP-9 *System Backup* and CP-9(1) *Testing for Reliability and Integrity* (the backup and restore test in `docs/06-backups-design.md`)
- PCI DSS v4.0, requirement 10.5.1 (the log-retention benchmark in `docs/05-syslog-design.md`)
- IETF RFCs 1997, 2136, 2182, 2827, 4271, 4703, 5082, 5216, 5424, 5425, 5880, 6614, 6996, 7454, 8212, 8573, 8945, 9662

## Books

- David Flores, Christian Adell, Josh VanDeraa, *Modern Network Observability* (Packt, 2024), and its [lab repository](https://github.com/network-observability/network-observability-lab)
- Narbik Kocharians et al., *CCIE Enterprise Infrastructure Foundation* (Cisco Press), BGP chapter

## Projects

Nautobot and its Golden Config, Nornir, Secrets Providers, DNS Models and BGP Models apps (Network to Code); Nornir; NAPALM; Netmiko; containerlab; netlab; Arista cEOS; ISC Kea and BIND 9; HashiCorp Vault; tac_plus-ng (Marc Huber); chrony; rsyslog; FreeRADIUS; wpa_supplicant (Jouni Malinen); [age](https://github.com/FiloSottile/age) (Filippo Valsorda); [rclone](https://rclone.org/) (Nick Craig-Wood); gnmic; Prometheus and Alertmanager; Grafana; [netutils](https://github.com/networktocode/netutils) (Network to Code), whose `section_config` cuts a config into compliance features; [hier_config](https://github.com/netdevops/hier_config), which writes the remediation lines of a single-feature config plan.

## Services

[Cloudflare R2](https://developers.cloudflare.com/r2/): the off-site copy of the lab's own state, with its bucket lock and lifecycle rules (`docs/06-backups-design.md` §6).
