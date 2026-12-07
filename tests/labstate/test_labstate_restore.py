"""Restore test (labstate/restore.py): the pure parts, offline. The restores themselves need
Docker, the unseal keys and the age key, so they are proved live (docs/06 §6, step h6)."""

import json

from executor.precheck import GREEN, RED
from labstate import restore as r
from labstate.backup import sha256

VAULT_COMPOSE = "    image: hashicorp/vault:2.2.2@sha256:" + "d" * 64 + "\n"
PG_COMPOSE = "  image: netops-nautobot:3.2.10-lab2\n    image: postgres:17.12-alpine@sha256:" + "f" * 64 + "\n"


def test_pinned_image_takes_only_digest_pinned_images():
    assert r.pinned_image(VAULT_COMPOSE, "hashicorp/vault") == "hashicorp/vault:2.2.2@sha256:" + "d" * 64
    assert r.pinned_image(PG_COMPOSE, "postgres") == "postgres:17.12-alpine@sha256:" + "f" * 64


def test_pinned_image_refuses_an_unpinned_image():
    import pytest
    with pytest.raises(ValueError):
        r.pinned_image("image: postgres:17\n", "postgres")


def test_the_repo_compose_files_have_pinned_images():
    assert "@sha256:" in r.pinned_image(r.VAULT_IMAGE_FILE.read_text(), "hashicorp/vault")
    assert "@sha256:" in r.pinned_image(r.PG_IMAGE_FILE.read_text(), "postgres")


def test_newest_manifest_ignores_other_names():
    names = ["manifest-20261207T154636Z.json", "manifest-20261208T064305Z.json", "notes.txt", "manifest-x.json"]
    assert r.newest_manifest(names) == "manifest-20261208T064305Z.json"
    assert r.newest_manifest(["readme"]) is None


def test_check_downloads_compares_sha256(tmp_path):
    (tmp_path / "v.age").write_bytes(b"vault")
    (tmp_path / "n.age").write_bytes(b"dump")
    m = {"files": {"vault": {"name": "v.age", "sha256": sha256(tmp_path / "v.age")},
                   "nautobot": {"name": "n.age", "sha256": sha256(tmp_path / "n.age")}}}
    assert r.check_downloads(m, tmp_path)[0] == GREEN
    (tmp_path / "n.age").write_bytes(b"tampered")
    status, detail = r.check_downloads(m, tmp_path)
    assert status == RED and "nautobot" in detail
    assert r.check_downloads({"files": {}}, tmp_path)[0] == RED


def test_valid_age_key():
    assert r.valid_age_key("AGE-SECRET-KEY-1" + "Q" * 58)
    assert not r.valid_age_key("age1" + "q" * 58)
    assert not r.valid_age_key("# created: 2026-12-07")
    assert not r.valid_age_key("AGE-SECRET-KEY-1" + "Q" * 57)


def test_parse_counts_and_compare():
    live = r.parse_counts("dcim_device|6\ndcim_location|7\n")
    assert live == {"dcim_device": 6, "dcim_location": 7}
    assert r.compare_counts({"dcim_device": 6, "dcim_location": 7}, live, ("dcim_device", "dcim_location"))[0] == GREEN
    status, lines = r.compare_counts({"dcim_device": 5, "dcim_location": 7}, live, ("dcim_device", "dcim_location"))
    assert status == RED and "dcim_device: restored 5, live 6" in lines
    assert r.compare_counts({}, live, ("dcim_device",))[0] == RED


def test_count_sql_names_every_table():
    sql = r.count_sql(("dcim_device", "ipam_prefix"))
    assert sql == "select 'dcim_device', count(*) from dcim_device union all select 'ipam_prefix', count(*) from ipam_prefix;"


def test_throwaways_never_share_a_name_with_live_containers():
    assert r.TV != "netops-vault-vault-1" and r.TP != r.POSTGRES
    assert json.dumps(r.KNOWN_PATHS)   # paths only: metadata is read, never a value
