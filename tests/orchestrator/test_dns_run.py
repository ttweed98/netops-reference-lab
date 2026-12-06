"""orchestrator/dns.py with the hidden primary and the secondaries in memory.

What must hold: nothing is sent without intent, a saveable run record, the executor's
key and a typed run ID; a zone the primary can't serve refuses the run; after the
update the primary must equal intent and both secondaries must hold its serial and
answer every record; otherwise the inverse update is sent and the zones are proved
back as they were.
"""

import pytest

from executor import dns as real
from orchestrator import dns as orch

FWD, REV = "mgmt.netops.internal", "255.10.in-addr.arpa"
NS = ["ns-mgmt-01.mgmt.netops.internal", "ns-mgmt-02.mgmt.netops.internal"]


def zone(name, **kw):
    return real.Zone(name=name, ttl=3600, mname="ns-mgmt-pri.mgmt.netops.internal", rname="hostmaster@" + FWD,
                     refresh=3600, retry=600, expire=1209600, minimum=3600, ns=list(NS), **kw)


ZONES = [zone(REV, ptr={"1.0": "dc-core-01." + FWD}),
         zone(FWD, a={"ns-mgmt-pri": "10.255.100.60", "ns-mgmt-01": "10.255.100.61", "ns-mgmt-02": "10.255.100.62",
                      "dc-core-01": "10.255.0.1"})]


class Key:
    class name:
        @staticmethod
        def to_text():
            return "mgmt-executor."


class Ex:
    """executor.dns with a primary and two secondaries in memory."""
    DNSIntentError = real.DNSIntentError
    intended = staticmethod(real.intended)
    diff = staticmethod(real.diff)

    def __init__(self, bootstrapped=True, published=False, unreadable=False, refuse=(), propagate=True,
                 key_error=False, intent_error=None, undo_refused=False, owned=None):
        self.calls, self.refuse, self.propagate = [], refuse, propagate
        self.unreadable, self.key_error, self.intent_error, self.undo_refused = unreadable, key_error, intent_error, undo_refused
        self.owned = owned or {}
        self.primary, self.serial = {}, {}
        for z in ZONES:
            full = real.intended(z)
            # the first-start file: SOA (apart), NS, and the A records of the in-zone NS names only
            boot = {r for r in full if r[1] == "NS" or r[0].startswith(("ns-mgmt-01.", "ns-mgmt-02."))}
            self.primary[z.name] = set(full if published else boot if bootstrapped else set())
            self.serial[z.name] = 1
        self.secondary = {ip: {n: (set(r), self.serial[n]) for n, r in self.primary.items()}
                          for ip in ("10.255.100.61", "10.255.100.62")}

    def zones(self, view):
        if self.intent_error:
            raise real.DNSIntentError(self.intent_error)
        return ZONES

    servers = staticmethod(real.servers)

    @staticmethod
    def control_addresses(srv):
        return srv   # management-plane servers are reached where intent puts them

    def tsig_key(self, view):
        if self.key_error:
            raise PermissionError("permission denied")
        return Key

    def ddns_ownership(self, view):
        return {"keys": ["data-ddns-dc-srv-01"] if self.owned else [], "zones": self.owned}

    def read_live(self, zone_name, primary, key, owned=None):
        if self.unreadable:
            raise ConnectionRefusedError("connection refused")
        mine = {r for r in self.primary[zone_name] if not real.ddns_owned(r[0], owned)}
        return {"records": mine, "serial": self.serial[zone_name], "other": [],
                "ddns": len(self.primary[zone_name]) - len(mine)}

    def send_update(self, zone_name, primary, key, ttl, add, delete):
        self.calls.append(("update", zone_name, len(add), len(delete)))
        inverse = any(c[0] == "update" and c[1] == zone_name for c in self.calls[:-1])
        if zone_name in self.refuse or (inverse and self.undo_refused):
            return False, "REFUSED"
        self.primary[zone_name] = (self.primary[zone_name] - set(delete)) | set(add)
        self.serial[zone_name] += 1
        if self.propagate:
            for ip in self.secondary:
                self.secondary[ip][zone_name] = (set(self.primary[zone_name]), self.serial[zone_name])
        return True, "NOERROR"

    def serial_at(self, ip, zone_name):
        return self.secondary[ip][zone_name][1]

    def answers(self, ip, owner, rtype):
        for name, (recs, _) in self.secondary[ip].items():
            if owner == name or owner.endswith("." + name):
                return {v for o, t, v in recs if o == owner and t == rtype}
        return set()


class Store:
    def __init__(self, problem=None):
        self.problem, self.saved = problem, []

    def ready(self):
        return self.problem

    def save(self, rec):
        self.saved.append(rec)
        return {"file": "runs/x.json", "pushed": True}


TYPED = {"value": None}


@pytest.fixture(autouse=True)
def typed_run_id(monkeypatch):
    real_init = orch.RunRecord.__init__

    def init(self, *a, **kw):
        real_init(self, *a, **kw)
        if TYPED["value"] != "cancel":
            TYPED["value"] = self.run_id
    monkeypatch.setattr(orch.RunRecord, "__init__", init)
    TYPED["value"] = None
    yield


def run(ex, tmp, store=None):
    store = store or Store()
    out = []
    rec = orch.run_dns("mgmt", store, ex=ex, read=lambda p: TYPED["value"], write=out.append, lock_root=tmp,
                       sleep=lambda s: None, clock=iter(range(0, 100_000, 10)).__next__, window_s=60)
    return rec, out, store


def test_bootstrapped_zones_get_every_record_and_both_secondaries_answer(tmp_path):
    ex = Ex()
    rec, out, store = run(ex, tmp_path)
    assert rec.data["outcome"] == "published", rec.data["reason"]
    assert ex.calls == [("update", REV, 1, 0), ("update", FWD, 2, 0)]
    assert ex.primary[FWD] == real.intended(ZONES[1]) and ex.serial[FWD] == 2
    assert any("+ dc-core-01.mgmt.netops.internal A 10.255.0.1" in line for line in out)
    assert store.saved == [rec] and rec.data["mode"] == "dns"


def test_zones_already_on_intent_need_no_approval_and_are_no_change(tmp_path):
    TYPED["value"] = "cancel"     # would cancel if it were asked
    ex = Ex(published=True)
    rec, _, _ = run(ex, tmp_path)
    assert rec.data["outcome"] == "no change" and ex.calls == []


def test_anything_but_the_typed_run_id_cancels_with_nothing_sent(tmp_path):
    TYPED["value"] = "cancel"
    ex = Ex()
    rec, _, _ = run(ex, tmp_path)
    assert rec.data["outcome"] == "cancelled" and ex.calls == []


@pytest.mark.parametrize("kw, words", [
    ({"unreadable": True}, "could not be read from the hidden primary"),
    ({"key_error": True}, "TSIG key could not be read"),
    ({"intent_error": "DNS view mgmt has no zones in Nautobot"}, "no zones"),
])
def test_unreadable_zone_missing_key_or_bad_intent_refuses(tmp_path, kw, words):
    ex = Ex(**kw)
    rec, _, store = run(ex, tmp_path)
    assert rec.data["outcome"] == "refused" and words in rec.data["reason"] and ex.calls == []
    assert store.saved == [rec]


def test_no_run_record_nothing_sent(tmp_path):
    ex = Ex()
    rec, _, _ = run(ex, tmp_path, Store(problem="uncommitted changes"))
    assert rec.data["outcome"] == "refused" and ex.calls == []


def test_secondaries_that_never_catch_up_mean_the_update_is_taken_back(tmp_path):
    ex = Ex(propagate=False)
    rec, _, _ = run(ex, tmp_path)
    assert rec.data["outcome"] == "rolled back", rec.data["reason"]
    assert ex.calls[-2:] == [("update", REV, 0, 1), ("update", FWD, 0, 2)]   # the inverse of each
    boot = Ex()
    assert ex.primary == boot.primary


def test_a_refused_second_update_undoes_the_first(tmp_path):
    ex = Ex(refuse=(FWD,))
    rec, _, _ = run(ex, tmp_path)
    assert rec.data["outcome"] == "rolled back" and f"update of {FWD} refused" in rec.data["reason"]
    assert ex.primary[REV] == Ex().primary[REV]


def test_a_refused_first_update_changed_nothing(tmp_path):
    ex = Ex(refuse=(REV,))
    rec, _, _ = run(ex, tmp_path)
    assert rec.data["outcome"] == "failed" and "nothing was changed" in rec.data["reason"]


def test_an_undo_that_is_refused_says_so(tmp_path):
    ex = Ex(propagate=False, undo_refused=True)
    rec, out, _ = run(ex, tmp_path)
    assert rec.data["outcome"] == "rollback failed" and any("ROLLBACK FAILED" in line for line in out)


def test_a_locked_view_refuses(tmp_path):
    (tmp_path / "dns-mgmt.lock").write_text("R-other")
    ex = Ex()
    rec, _, _ = run(ex, tmp_path)
    assert rec.data["outcome"] == "refused" and "locked" in rec.data["reason"] and ex.calls == []


def test_names_kea_ddns_owns_are_left_alone(tmp_path):
    """A DDNS name in the zone (here under a host's subdomain) is neither deleted nor
    reported; Nautobot's own name inside a DDNS domain is still published (docs/02 §5.12)."""
    host = ("eth1-10.br1-host-01." + FWD, "A", "10.1.10.10")
    owned = {FWD: {"subdomains": ["br1-host-01." + FWD], "types": "A DHCID", "keep": []}}
    ex = Ex(published=True, owned=owned)
    ex.primary[FWD].add(host)
    for ip in ex.secondary:
        ex.secondary[ip][FWD] = (set(ex.primary[FWD]), ex.serial[FWD])
    rec, _, _ = run(ex, tmp_path)
    assert rec.data["outcome"] == "no change" and ex.calls == [] and host in ex.primary[FWD]
    plan = [s for s in rec.data["steps"] if s["name"] == f"plan {FWD}"][0]
    assert "DDNS-owned): 1 records" in plan["detail"]


def test_without_kea_intent_nothing_is_published(tmp_path):
    """If DDNS ownership can't be worked out, the run is refused rather than guessing."""
    ex = Ex()
    ex.ddns_ownership = lambda view: (_ for _ in ()).throw(real.DNSIntentError("DDNS ownership (Kea intent): x"))
    rec, _, _ = run(ex, tmp_path)
    assert rec.data["outcome"] == "refused" and "DDNS ownership" in rec.data["reason"] and ex.calls == []
