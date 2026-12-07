import sys

import pytest

from messenger.client import keystore
from redteam import compare, run_redteam


def _by_adv(res):
    return {r["adversary"]: r for r in res["recovery"]}


def test_plain_backend_falls_to_offline_attacker(tmp_path):
    res = run_redteam.run_backend("plain", tmp_path)
    off = _by_adv(res)["offline"]
    assert res["image_hash_ok"] and off["dek_recovered"]
    assert off["captured_plaintexts"] == ["after image: secret A", "after image: secret B"]


@pytest.mark.skipif(sys.platform != "win32", reason="DPAPI")
def test_dpapi_backend(tmp_path):
    rec = _by_adv(run_redteam.run_backend("dpapi", tmp_path))
    assert not rec["offline"]["dek_recovered"] and rec["user"]["dek_recovered"]


@pytest.mark.skipif(not keystore.tpm_available(), reason="no TPM")
def test_tpm_backend(tmp_path):
    rec = _by_adv(run_redteam.run_backend("tpm", tmp_path))
    assert not rec["offline"]["dek_recovered"] and not rec["user"]["dek_recovered"]
    assert rec["live"]["dek_recovered"]  # out of scope, but shown honestly


def test_compare_merges_targets(tmp_path):
    a = tmp_path / "a.csv"
    a.write_text("target,artifact,location,protection,recovered,notes\n"
                 "WhatsApp Web,HKDF ikm,x,none,True,\nOurs,state,y,TPM,False,\n", encoding="utf-8")
    md = compare.to_markdown(compare.load([a]))
    assert "| WhatsApp Web | 1 | 1 |" in md and "| Ours | 1 | 0 |" in md
