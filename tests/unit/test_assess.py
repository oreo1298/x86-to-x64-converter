"""assess against the synthetic Windows 10 x86 tree (tests/synth.py)."""
import json
import os
from pathlib import Path

import pytest

from tests import synth
from x2x.assess.run import assess
from x2x.core.srcview import SourceView

GOLDEN = Path(__file__).parent.parent / "golden" / "assess-synth.json"


def run(tmp_path, **kw):
    build_kw = {k: kw.pop(k) for k in ("system_kw", "software_kw", "hibernated", "syswow64", "extra_loader") if k in kw}
    root = synth.build_tree(tmp_path / "vol", **build_kw)
    kw.setdefault("extra_facts", {"volume": {"free_bytes": 64 << 30}})
    return assess(SourceView(str(root)), **kw)


def by_id(doc, key="checks"):
    return {c["id"]: c for c in doc[key]}


def test_synthetic_golden(tmp_path):
    doc = run(tmp_path)
    text = json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    if os.environ.get("X2X_UPDATE_GOLDEN"):
        GOLDEN.parent.mkdir(exist_ok=True)
        GOLDEN.write_text(text, encoding="utf-8")
    assert GOLDEN.exists(), "run with X2X_UPDATE_GOLDEN=1 to create the golden file"
    assert text == GOLDEN.read_text(encoding="utf-8")


def test_deterministic(tmp_path):
    a = run(tmp_path / "a")
    b = run(tmp_path / "b")
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def test_checks_pass_on_clean_source(tmp_path):
    doc = run(tmp_path)
    c = by_id(doc)
    for cid in ("scope.arch", "scope.version", "scope.hives", "state.pending", "state.hibernation", "boot.multiboot",
                "cpu.long_mode", "cpu.cmpxchg16b", "cpu.lahf_sahf", "cpu.prefetchw", "storage.boot_driver", "firmware.type",
                "volume.free_space"):
        assert c[cid]["status"] == "pass", (cid, c[cid])
    assert c["disk.layout"]["status"] == "skip"
    assert c["target.image"]["status"] == "skip"
    assert doc["verdict"] == "ok"
    os_ = doc["source"]["os"]
    assert os_["build"] == 19045 and os_["arch"] == "x86" and os_["edition_id"] == "Professional"
    assert os_["product_key"] == {"present": True, "last5": "3V66T", "generic": True}
    assert "_full" not in json.dumps(doc)
    assert doc["source"]["identity"]["computer_name"] == "X2X-GOLDEN"
    assert doc["source"]["identity"]["time_zone"] == "Mountain Standard Time"
    assert [u["sid"] for u in doc["source"]["users"]] == ["S-1-5-18", synth.ALICE]


def test_inventory_items(tmp_path):
    doc = run(tmp_path)
    items = by_id(doc, "items")
    want = {
        "driver:acmeflt": "driver.kernel_x86",
        "driver:acmevd": "driver.kernel_x86",
        "service:acmesvc": "service.win32",
        "service:acmeshared": "service.svchost_dll",
        "plugin:shell_extension:" + synth.CLSID_SHELL.lower(): "inproc.shell_extension",
        "plugin:shell_extension:" + synth.CLSID_OVL.lower(): "inproc.shell_extension",
        "plugin:credential_provider:" + synth.CLSID_CP.lower(): "inproc.credential_provider",
        "plugin:print_monitor:acme port monitor": "inproc.print_monitor",
        "plugin:print_driver:acme laserjet 9000": "inproc.print_driver",
        "plugin:lsa_package:acmepwf": "inproc.lsa_package",
        "plugin:boot_execute:acmeboot": "native.boot_execute",
        "plugin:appcert_dll:acmecert": "inproc.appcert_dll",
        "plugin:winsock_lsp:acmelsp.dll": "inproc.winsock_lsp",
        "printer:acme laserjet 9000": "printer.queue",
        "app:" + synth.MSI_OK.lower(): "app.msi",
        "app:" + synth.MSI_NOCACHE.lower(): "app.msi_no_cache",
        "app:acmesuite": "app.has_kernel_driver",
        "task:\\acmeupdate": "task.custom",
        "task:\\nightly backup": "task.stored_credentials",
        "odbc:hklm\\software\\odbc\\odbc.ini:acmedb": "odbc.dsn32",
        "env:acme_home": "env.var",
        "env:path:c:\\tools\\bin": "env.var",
        "net:" + synth.NIC.lower(): "netcfg.static",
        "sxs:microsoft.vc90.crt": "sxs.assembly",
        "sxs:acme.runtime": "sxs.assembly",
        "x16:program files\\oldapp": "x16.ne_executable",
        "x16:dosgames": "x16.dos_mz",
        "security:acme antivirus": "app.security_product",
    }
    for iid, code in want.items():
        assert iid in items, (iid, sorted(items))
        assert items[iid]["reason_code"] == code, (iid, items[iid])
    run_ids = [i for i in items if i.startswith("run:")]
    assert any("acmetray" in i for i in run_ids) and any("alicetool" in i for i in run_ids)
    assert not any("securityhealth" in i for i in run_ids)       # Microsoft inbox entry skipped
    uwp = [i for i in items if i.startswith("uwp:")]
    assert len(uwp) == 1 and "somevendor.coolapp" in uwp[0]          # calculator is provisioned, VCLibs is a framework
    # Inbox/Microsoft things never show up.
    assert not any(k in items for k in ("driver:storahci", "service:dhcp", "plugin:shell_extension:" + synth.CLSID_MS.lower()))
    assert "service:orphan" not in items
    assert items["driver:oldvd"]["outcome"] == "info"               # disabled driver
    x16 = items["x16:program files\\oldapp"]
    assert sorted(f.rsplit("\\", 1)[-1] for f in x16["files"]) == ["DOSUTIL.EXE", "OLDAPP.EXE", "SETUP.COM"]
    assert items["driver:acmeflt"]["alternatives"]
    assert "app:hku:" + synth.ALICE.lower() + ":alicetool" in items
    assert "app:kb123" not in items and "app:hidden" not in items
    assert set(items["app:acmesuite"]["related"]) >= {"driver:acmevd", "service:acmesvc"}


@pytest.mark.parametrize("kw,check,code", [
    ({"software_kw": {"build": "19044"}}, "scope.version", "scope.source_version"),
    ({"software_kw": {"edition": "ServerStandard"}}, "scope.version", "scope.edition"),
    ({"software_kw": {"insider": True}}, "scope.insider", "scope.insider"),
    ({"system_kw": {"arch": "AMD64"}}, "scope.arch", "scope.source_arch"),
    ({"syswow64": True}, "scope.arch", "scope.source_arch"),
    ({"system_kw": {"pending": True}}, "state.pending", "scope.pending_reboot"),
    ({"hibernated": True}, "state.hibernation", "scope.hibernated"),
    ({"system_kw": {"firmware": 2}}, "firmware.type", "firmware.uefi_ia32"),
    ({"extra_loader": True}, "boot.multiboot", "scope.multiboot"),
    ({"system_kw": {"storage_service": "acmeraid"}}, "storage.boot_driver", "storage.no_inbox_x64_driver"),
    ({"extra_facts": {"volume": {"free_bytes": 1 << 30}}}, "volume.free_space", "scope.free_space"),
])
def test_blockers(tmp_path, kw, check, code):
    doc = run(tmp_path, **kw)
    c = by_id(doc)[check]
    assert c["status"] == "fail" and c["reason_code"] == code, c
    assert doc["verdict"] == "blocked"
    assert code in doc["summary"]["blockers"]


def test_release_builds_are_not_insider(tmp_path):
    # A newer *release* (Windows 11, Server) is refused by scope.version, not reported as Insider.
    # (Found by the Windows CI live run: Server 2025 ge_release was flagged as Insider.)
    doc = run(tmp_path, software_kw={"build": "22631", "product": "Windows 11 Pro",
                                     "lab": "22621.1.x86fre.ni_release.220506-1250"})
    ids = by_id(doc)
    assert "scope.insider" not in ids
    assert ids["scope.version"]["status"] == "fail" and "Windows 11" in ids["scope.version"]["message"]


def test_server_source_refused_as_server(tmp_path):
    doc = run(tmp_path, software_kw={"build": "17763", "edition": "ServerStandard", "product": "Windows Server 2019 Standard",
                                     "installation_type": "Server", "lab": "17763.1.x86fre.rs5_release.180914-1434"})
    c = by_id(doc)["scope.version"]
    assert c["status"] == "fail" and "Windows Server" in c["message"] and c["reason_code"] == "scope.source_version"
    assert "scope.insider" not in by_id(doc)


def test_ltsc_is_beta_warning(tmp_path):
    doc = run(tmp_path, software_kw={"build": "17763", "edition": "EnterpriseS", "product": "Windows 10 Enterprise LTSC 2019"})
    assert by_id(doc)["scope.version"]["status"] == "warn"
    assert doc["verdict"] == "ok_with_warnings"


def test_no_windows(tmp_path):
    (tmp_path / "empty").mkdir()
    doc = assess(SourceView(str(tmp_path / "empty")))
    assert doc["verdict"] == "blocked" and doc["checks"][0]["reason_code"] == "scope.no_windows"
    assert doc["items"] == []
