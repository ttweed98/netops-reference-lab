# Acknowledgments

This lab is built from public work by people and organizations who share what they know. Every design decision in `docs/` cites its source; this page credits them in one place.

## People

**Sif Baksh** — for the essays that shaped how this lab reads, changes and reports on the network:
- [Observability Is Not Monitoring: Turning Network State into Evidence](https://sifbaksh.com/blog/observability-is-not-monitoring-turning-network-state-into-evidence/): evidence carries its source, freshness and collection status; unknown or stale is never green; verify after every deploy.
- [Collector vs Executor: Reading the Network Is Not the Same as Changing It](https://sifbaksh.com/blog/collector-vs-executor-reading-network-not-same-as-changing-it/): the separate read path and write path.
- ["Source of Truth" Is Confusing Network Automation Teams](https://sifbaksh.com/blog/source-of-truth-intent-vs-operational-state-network-automation/): intent vs operational state, and drift as the gap between them.

**Christian Adell Querol** — for [*Designing Network Automation at Scale*](https://designingnetworkautomation.com/), free to read online, whose chapters on intent, the source of truth, execution, security and closed-loop automation guide the design of Phases 4 to 7; for his work on the NAF framework; and as a co-author of *Modern Network Observability* (below).

**Kirk Byers** — for the foundational libraries this lab's executor and collector stand on: he created [Netmiko](https://github.com/ktbyers/netmiko), co-authored [NAPALM](https://github.com/napalm-automation/napalm) and co-founded [Nornir](https://github.com/nornir-automation/nornir); and for his teaching at [pynet.twb-tech.com](https://pynet.twb-tech.com/), including [Netmiko and what constitutes done](https://pynet.twb-tech.com/blog/automation/netmiko-what-is-done.html).

## Frameworks and standards

- Network Automation Forum, [NAF Framework](https://reference.networkautomation.forum/Framework/Framework/): the building blocks this lab is organized around
- NIST SP 800-81r3, [Secure Domain Name System (DNS) Deployment Guide](https://doi.org/10.6028/NIST.SP.800-81r3) (2026)
- NSA, *Network Infrastructure Security Guidance* (PP-22-0266)
- DISA Network Device Management STIG
- IETF RFCs 2136, 2182, 4703, 5880, 7454, 8573, 8945

## Books

- David Flores, Christian Adell, Josh VanDeraa, *Modern Network Observability* (Packt, 2024), and its [lab repository](https://github.com/network-observability/network-observability-lab)

## Projects

Nautobot and its Golden Config, Nornir, Secrets Providers and DNS Models apps (Network to Code); Nornir; NAPALM; Netmiko; containerlab; Arista cEOS; ISC Kea and BIND 9; HashiCorp Vault; tac_plus-ng (Marc Huber); chrony; gnmic; Prometheus; Grafana.
