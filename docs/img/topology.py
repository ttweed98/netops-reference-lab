"""Draw docs/img/topology-v1.svg: the lab as built, network and management plane.

    uv run python docs/img/topology.py            write the SVG
    uv run python docs/img/topology.py --check    exit 1 if the committed SVG is not what this draws

The README shows the SVG, and devnetauto.com/lab shows a copy of it (public/lab/topology-v1.svg
in the blog repo). The diagram must never lag the lab, so tests/diagram/test_topology.py (in CI)
fails when:
  - a node in topology/lab.clab.yml is not on it
  - a service in nautobot/seed/sites.yaml (services) is not on a card, or a "planned" card names
    a service that the seed now declares (built: draw it as built)
  - the committed SVG is not this script's output (someone edited one without the other)
Service addresses are read from the seed, never typed here.

When a build adds a node or a service: add it here, run this script, commit the SVG with it,
and copy the SVG to the blog repo (handover §8).
"""

import sys
from pathlib import Path
from xml.sax.saxutils import escape

import yaml

ROOT = Path(__file__).resolve().parent.parent.parent
OUT = Path(__file__).resolve().parent / "topology-v1.svg"
SEED = ROOT / "nautobot" / "seed" / "sites.yaml"

W, H = 920, 892
INK, GREY, MUTED = "#2C2C2A", "#5F5E5A", "#444441"
DC_FILL, DC_LINE, DC_TEXT = "#EEEDFE", "#534AB7", "#3C3489"
BR_FILL, BR_LINE, BR_TEXT = "#E1F5EE", "#0F6E56", "#085041"
DEMO_FILL, DEMO_LINE, DEMO_TEXT = "#FAECE7", "#993C1D", "#712B13"
MG_FILL, MG_LINE = "#F1EFE8", "#888780"

# The management-plane cards. "services" are seed names (sites.yaml services): the card's
# address line comes from the seed. "where" is shown when a card has no seed services.
CARDS = [
    {"title": "Nautobot", "services": ["nautobot", "nautobot-worker"],
     "lines": ["Intent: IPAM, VLANs,", "BGP, DNS, config context;", "Golden Config renders"]},
    {"title": "Orchestration", "where": "lab host 10.255.255.254",
     "lines": ["Nornir · NAPALM · eAPI;", "approval, verify, undo;", "daily cert renewal"]},
    {"title": "Vault", "services": ["vault"],
     "lines": ["Secrets and 3 CAs:", "lab · Kea · 802.1X;", "an AppRole per service"]},
    {"title": "TACACS+ ×2", "services": ["tacacs-01", "tacacs-02"],
     "lines": ["tac_plus-ng from source:", "device logins and", "command authorization"]},
    {"title": "RADIUS ×2", "services": ["radius-01", "radius-02"],
     "lines": ["FreeRADIUS 3.2.11:", "RadSec to the routers,", "EAP-TLS for 802.1X"]},
    {"title": "NTP ×2", "services": ["ntp-01", "ntp-02"],
     "lines": ["chrony 4.9 from source:", "authenticated time", "for every device"]},
    {"title": "Syslog ×2", "services": ["syslog-01", "syslog-02"],
     "lines": ["rsyslog, mutual TLS,", "RFC 5424, 90 days;", "both get every message"]},
    {"title": "DNS, management ×3", "services": ["ns-mgmt-pri", "ns-mgmt-01", "ns-mgmt-02"],
     "lines": ["BIND 9.20: hidden", "primary + 2 secondaries;", "records from Nautobot"]},
    {"title": "Git (GitHub)", "where": "3 repositories",
     "lines": ["templates, intended", "configs, run records;", "CI on every commit"]},
    {"title": "Observability ×4", "services": ["gnmic", "prometheus", "grafana", "alertmanager"],
     "lines": ["gnmic: gNMI from every", "router · Prometheus ·", "Grafana · Alertmanager"]},
]

# The data center's server nodes and what runs in each (Compose services in their namespaces).
DC_SERVERS = [
    {"name": "dc-ns-01", "cx": 120, "lines": ["10.0.30.12", "DNS hidden primary"]},
    {"name": "dc-srv-01", "cx": 250, "lines": ["10.0.30.10", "Kea primary · DDNS", "DNS secondary"]},
    {"name": "dc-srv-02", "cx": 690, "lines": ["10.0.31.11", "Kea standby · DDNS", "DNS secondary"]},
]
CORES = [{"name": "dc-core-01", "cx": 360, "lo": "10.0.0.1"}, {"name": "dc-core-02", "cx": 560, "lo": "10.0.0.2"}]
CORE_Y = 183
BRANCH_X = [20, 195, 370, 545, 720]


class Svg:
    def __init__(self):
        self.parts = []

    def add(self, s):
        self.parts.append(s)

    def text(self, x, y, s, size=11, weight=400, fill=GREY, anchor="start", style=""):
        st = f' font-style="{style}"' if style else ""
        self.add(f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-size="{size}" font-weight="{weight}" '
                 f'fill="{fill}"{st}>{escape(s)}</text>')

    def line(self, x1, y1, x2, y2, stroke=MG_LINE, width=1.5, dash=""):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{stroke}" stroke-width="{width}"{d}/>')

    def rect(self, x, y, w, h, fill, stroke, rx=12, dash="", width=1, opacity=None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        o = f' fill-opacity="{opacity}"' if opacity is not None else ""
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}"{o} stroke="{stroke}" '
                 f'stroke-width="{width}"{d}/>')

    def router(self, cx, cy, fill):
        self.add(f'<circle cx="{cx}" cy="{cy}" r="24" fill="{fill}"/>')
        self.line(cx - 12, cy - 6, cx + 11, cy - 6, "#fff", 3)
        self.parts[-1] = self.parts[-1][:-2] + ' marker-end="url(#wa)"/>'
        self.line(cx + 12, cy + 6, cx - 11, cy + 6, "#fff", 3)
        self.parts[-1] = self.parts[-1][:-2] + ' marker-end="url(#wa)"/>'

    def server(self, cx, top):
        x = cx - 14
        self.rect(x, top, 28, 46, "#F1EFE8", MUTED, rx=3, width=1.2)
        for dy in (10, 20, 30):
            self.line(x + 5, top + dy, x + 23, top + dy, MUTED, 1)
        self.add(f'<circle cx="{cx}" cy="{top + 39}" r="2" fill="#0F6E56"/>')

    def host(self, x, y):
        self.rect(x, y, 44, 28, "#F1EFE8", MUTED, rx=3, width=1.2)
        self.rect(x + 5, y + 4, 34, 20, "#ffffff", GREY, rx=1, width=0.6)
        self.add(f'<rect x="{x + 18}" y="{y + 28}" width="8" height="5" fill="{MUTED}"/>'
                 f'<rect x="{x + 10}" y="{y + 33}" width="24" height="3" rx="1" fill="{MUTED}"/>')

    def render(self):
        head = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
                'font-family="Segoe UI, Helvetica, Arial, sans-serif">\n'
                "<title>NetOps Reference Lab v1: network and management plane</title>\n"
                '<defs><marker id="wa" viewBox="0 0 10 10" refX="7" refY="5" markerWidth="4" markerHeight="4" '
                'orient="auto"><path d="M0 0L10 5L0 10z" fill="#fff"/></marker></defs>\n'
                f'<rect width="{W}" height="{H}" fill="#ffffff"/>\n')
        return head + "\n".join(self.parts) + "\n</svg>\n"


def addresses(seed: dict, names: list[str]) -> str:
    """'10.255.100.21 · .22' from the seed's addresses, in the card's order. Four or more
    consecutive addresses in one /24 are written as a range ('10.255.100.41–.44'), to fit."""
    ips = [str(seed["services"][n]) for n in names]
    first = ips[0]
    nets = {ip.rsplit(".", 1)[0] for ip in ips}
    last = [int(ip.rsplit(".", 1)[1]) for ip in ips]
    if len(ips) >= 4 and len(nets) == 1 and last == list(range(last[0], last[0] + len(ips))):
        return f"{first}–.{last[-1]}"
    return " · ".join([first] + ["." + ip.rsplit(".", 1)[1] for ip in ips[1:]])


def draw(seed: dict) -> str:
    s = Svg()
    s.text(460, 36, "NetOps Reference Lab · v1", 20, 600, INK, "middle")
    s.text(460, 58, "Arista cEOS · eBGP hub-and-spoke · site N = 10.N.0.0/16 = AS 6500N", 13, 400, GREY, "middle")

    # WAN links first: the DC box sits over their upper ends
    for i, bx in enumerate(BRANCH_X):
        demo = i == 4
        for c in CORES:
            s.line(c["cx"], CORE_Y + 24, bx + 36, 368, DEMO_LINE if demo else MG_LINE, 1.5, "6 4" if demo else "")

    # data center
    s.rect(20, 76, 880, 222, DC_FILL, DC_LINE, dash="6 4", opacity=0.92)
    s.text(40, 288, "Data center · site 0 · AS 65000 · 10.0.0.0/16", 13, 600, DC_TEXT)
    s.line(384, CORE_Y, 536, CORE_Y, DC_LINE, 3)
    s.text(460, CORE_Y - 8, "10.0.1.0/31 · iBGP", 11, 400, DC_TEXT, "middle")
    # server links: dc-srv-01 and dc-ns-01 on dc-core-01, dc-srv-02 on dc-core-02
    s.line(336, CORE_Y, 264, CORE_Y)
    s.add(f'<polyline points="346,{CORE_Y + 19} 346,246 120,246 120,206" fill="none" stroke="{MG_LINE}" stroke-width="1.5"/>')
    s.line(584, CORE_Y, 676, CORE_Y)
    for c in CORES:
        s.router(c["cx"], CORE_Y, DC_LINE)
        s.text(c["cx"], 128, c["name"], 13, 600, DC_TEXT, "middle")
        s.text(c["cx"], 143, f"Lo0 {c['lo']}", 11, 400, GREY, "middle")
    for srv in DC_SERVERS:
        s.server(srv["cx"], 160)
        top = 154 - 14 * len(srv["lines"])
        s.text(srv["cx"], top, srv["name"], 13, 600, MUTED, "middle")
        for k, ln in enumerate(srv["lines"]):
            s.text(srv["cx"], top + 14 * (k + 1), ln, 11, 400, GREY, "middle")
    s.text(810, 258, "DHCP and DNS for every", 11, 400, DC_TEXT, "middle")
    s.text(810, 272, "branch network", 11, 400, DC_TEXT, "middle")

    # branches
    for i, bx in enumerate(BRANCH_X):
        n, demo = i + 1, i == 4
        fill, line, tcol = (DEMO_FILL, DEMO_LINE, DEMO_TEXT) if demo else (BR_FILL, BR_LINE, BR_TEXT)
        s.rect(bx, 330, 160, 212, fill, line, dash="6 4" if demo else "")
        s.text(bx + 80, 352, f"Branch {n} · demo" if demo else f"Branch {n}", 13, 600, tcol, "middle")
        rx = bx + 36
        s.line(rx, 416, rx, 460, line, 1.5, "6 4" if demo else "")
        s.router(rx, 392, line)
        s.text(bx + 68, 381, f"br{n}-rtr-01", 12, 600, tcol)
        s.text(bx + 68, 396, f"AS 6500{n}", 11)
        s.text(bx + 68, 410, f"Lo0 10.{n}.0.1", 11)
        s.host(bx + 14, 462)
        s.text(bx + 68, 471, f"br{n}-host-01", 12, 600, MUTED)
        s.text(bx + 68, 486, "VLANs 10–200", 11)
        s.text(bx + 68, 500, f"10.{n}.x.10", 11)
        s.text(bx + 68, 514, "DHCP · 802.1X", 11)
        s.text(bx + 80, 532, "802.1X port, DHCP snooping", 10, 400, tcol, "middle")

    # management plane
    s.rect(20, 560, 880, 280, MG_FILL, MG_LINE, dash="5 4", rx=10)
    s.text(460, 584, "Management plane · out of band · 10.255.0.0/16", 13, 600, MUTED, "middle")
    s.text(460, 601, "every device's Management0 (VRF MGMT) reaches these; nothing here routes into the data plane",
           11, 400, GREY, "middle")
    cw, ch, gap = 160, 104, 15
    for k, card in enumerate(CARDS):
        x, y = 30 + (k % 5) * (cw + gap), 614 + (k // 5) * (ch + 12)
        planned = "planned" in card
        s.rect(x, y, cw, ch, "#ffffff", MG_LINE, rx=8, dash="4 3" if planned else "")
        tcol = GREY if planned else INK
        s.text(x + 10, y + 20, card["title"], 12, 600, tcol)
        where = addresses(seed, card["services"]) if card.get("services") else card["where"]
        s.text(x + 10, y + 36, where, 11, 400, GREY)
        for j, ln in enumerate(card["lines"]):
            s.text(x + 10, y + 56 + 14 * j, ln, 11, 400, GREY if planned else MUTED, style="italic" if planned else "")

    # legend
    y = 868
    s.line(150, y, 180, y)
    s.text(188, y + 4, "eBGP WAN link (/31) · server link", 11)
    s.line(390, y, 420, y, DEMO_LINE, 1.5, "6 4")
    s.text(428, y + 4, "cabled, configured live in the demo", 11)
    if any("planned" in card for card in CARDS):   # the key only while something is planned
        s.rect(640, y - 7, 30, 14, "#ffffff", MG_LINE, rx=3, dash="4 3")
        s.text(678, y + 4, "planned", 11)
    return s.render()


def main(argv):
    seed = yaml.safe_load(SEED.read_text())
    svg = draw(seed)
    if "--check" in argv:
        same = OUT.is_file() and OUT.read_text() == svg
        print("topology-v1.svg is current" if same else "topology-v1.svg differs: run docs/img/topology.py and commit it")
        return 0 if same else 1
    OUT.write_text(svg)
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
