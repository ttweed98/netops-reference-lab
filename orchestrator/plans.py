"""Golden Config config plans, Nautobot's side of a single-feature push (docs/07 M12, J1-J3, J8).

A person makes a plan in Nautobot (Golden Config -> Config Plans -> generate: the router, the
plan type, the feature) and sets its status to Approved. The orchestrator only reads it, checks
it (refusals() below, J3), and records what happened by setting the plan's status (In Progress
at the commit, Completed or Failed after) and its Change Control ID (= the run ID). Through the
API a plan's text, router, type and features are read-only; status, Change Control ID and notes
are not. The orchestrator never sets a plan to Approved: that is a person's step in Nautobot.

J1: remediation plans (hier-config's lines that bring the feature to intent, including the "no"
lines a merge needs to remove anything), and manual plans with one feature named by --feature.
Intended and missing plans can't remove lines, so they are refused.
"""

import datetime as dt
import re
from dataclasses import dataclass, field

from executor.candidate import SECRET
from executor import features
from executor.secrethash import REF

API = "/api/plugins/golden-config"
ACCEPTED = ("remediation", "manual")
# Lines that set or carry a secret: they change through a full push (labelled, docs/07 §18) or a
# rekey, never through a plan.
SECRET_WORDS = re.compile(r"\b(password|secret)\s|\bkey\s+[0-9]\s|\bauthentication-key\b|\b(tacacs|radius)-server key\b",
                          re.I)


@dataclass
class Plan:
    id: str
    device: str
    plan_type: str
    features: list[str]
    status: str
    created: dt.datetime
    text: str
    change_control_id: str = ""
    approver: dict | None = field(default=None)


@dataclass
class Refusal:
    reason: str
    mark_failed: bool      # True: the plan itself can't be used (J8: Failed, with a note)


def parse_time(value: str) -> dt.datetime:
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def holds_secret(text: str) -> bool:
    return any(REF.search(ln) or SECRET.search(ln) or SECRET_WORDS.search(ln) for ln in text.splitlines())


def refusals(plan: Plan, device: str, feature_arg: str | None, compliance: dict | None) -> tuple[str | None, list[Refusal]]:
    """-> (the plan's one feature, reasons to refuse). J3: nothing here touches the router."""
    out: list[Refusal] = []
    if plan.device != device:
        out.append(Refusal(f"the plan is for {plan.device}, not {device}", False))
    if plan.status != "Approved":
        out.append(Refusal(f"the plan's status is {plan.status!r}: a person sets it to Approved in Nautobot first", False))
    if not plan.approver:
        out.append(Refusal("no change to Approved found in Nautobot's change log for this plan", False))
    feature = None
    if plan.plan_type not in ACCEPTED:
        out.append(Refusal(f"a {plan.plan_type} plan can't remove lines; generate a remediation plan (J1)", False))
    elif plan.plan_type == "remediation":
        if len(plan.features) != 1:
            out.append(Refusal(f"a remediation plan must cover exactly one feature, this one has "
                               f"{len(plan.features)}: {', '.join(plan.features) or 'none'}", False))
        else:
            feature = plan.features[0]
            if feature_arg and feature_arg != feature:
                out.append(Refusal(f"--feature {feature_arg} but the plan's feature is {feature}", False))
    else:  # manual
        if not feature_arg:
            out.append(Refusal("a manual plan needs --feature naming its one feature (J1)", False))
        else:
            feature = feature_arg
    if feature and feature not in features.names():
        out.append(Refusal(f"{feature!r} is not a feature in compliance/arista_eos.yml", False))
        feature = None
    if holds_secret(plan.text):
        out.append(Refusal("the plan sets a key or password: secrets change only through a full push or a rekey", True))
    if not plan.text.strip():
        out.append(Refusal("the plan holds no configuration", True))
    if feature:
        if compliance is None:
            out.append(Refusal(f"Golden Config has no compliance result for {device} {feature}: run compliance first",
                               False))
        else:
            if compliance.get("compliance") is True:
                out.append(Refusal(f"{device} {feature} is already compliant: nothing for the plan to do", True))
            updated = compliance.get("last_updated")
            if updated and parse_time(updated) > plan.created:
                out.append(Refusal(f"compliance for {feature} ran at {updated}, after the plan was made "
                                   f"({plan.created.isoformat()}): the plan may be stale, generate it again", True))
    return feature, out


class Nautobot:
    """The few calls a plan push needs, with the orchestrator's Nautobot token."""

    def __init__(self, session_factory, url: str):
        self.s, self.url, self._status = session_factory(), url, {}

    def _get(self, path: str, **params) -> dict:
        r = self.s.get(f"{self.url}{path}", params=params, timeout=30)
        r.raise_for_status()
        return r.json()

    def status_id(self, name: str) -> str:
        if name not in self._status:
            rows = self._get("/api/extras/statuses/", name=name,
                             content_types="nautobot_golden_config.configplan")["results"]
            if len(rows) != 1:
                raise ValueError(f"no config plan status {name!r} in Nautobot")
            self._status[name] = rows[0]["id"]
        return self._status[name]

    def plan(self, plan_id: str) -> Plan:
        # Nautobot 3.2 leaves many-to-many fields (a plan's features) out of an answer unless
        # asked: exclude_m2m=false (main handover §5; the first live plan push read none).
        p = self._get(f"{API}/config-plan/{plan_id}/", depth=1, exclude_m2m="false")
        if "feature" not in p:
            raise ValueError("Nautobot's answer for the plan has no feature field (exclude_m2m)")
        feats = [f.get("name") or f.get("slug") for f in p.get("feature") or [] if isinstance(f, dict)]
        plan = Plan(id=p["id"], device=(p.get("device") or {}).get("name", ""), plan_type=p.get("plan_type", ""),
                    features=feats, status=(p.get("status") or {}).get("name", ""),
                    created=parse_time(p["created"]), text=p.get("config_set") or "",
                    change_control_id=p.get("change_control_id") or "")
        plan.approver = self.approver(plan.id)
        return plan

    def approver(self, plan_id: str) -> dict | None:
        """The newest change log entry that left the plan Approved: {"user", "time"}."""
        approved = self.status_id("Approved")
        rows = self._get("/api/extras/object-changes/", changed_object_id=plan_id, limit=200)["results"]
        for row in sorted(rows, key=lambda r: r.get("time", ""), reverse=True):
            status = (row.get("object_data") or {}).get("status")
            sid = status.get("id") if isinstance(status, dict) else status
            if sid == approved:
                return {"user": row.get("user_name") or "?", "time": row.get("time")}
        return None

    def compliance(self, device: str, feature: str) -> dict | None:
        rules = {r["id"]: (r.get("feature") or {}).get("name")
                 for r in self._get(f"{API}/compliance-rule/", depth=1, limit=200)["results"]}
        for row in self._get(f"{API}/config-compliance/", device=device, limit=200)["results"]:
            rule = row.get("rule")
            if rules.get(rule.get("id") if isinstance(rule, dict) else rule) == feature:
                return row
        return None

    def set_status(self, plan_id: str, name: str, change_control_id: str | None = None) -> None:
        body = {"status": self.status_id(name)}
        if change_control_id is not None:
            body["change_control_id"] = change_control_id
        r = self.s.patch(f"{self.url}{API}/config-plan/{plan_id}/", json=body, timeout=30)
        r.raise_for_status()

    def note(self, plan_id: str, text: str) -> None:
        r = self.s.post(f"{self.url}{API}/config-plan/{plan_id}/notes/", json={"note": text[:2000]}, timeout=30)
        r.raise_for_status()
