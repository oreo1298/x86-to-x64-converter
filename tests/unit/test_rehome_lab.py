"""tools/rehome/x2x-rehome.sh against a fake Rehome (tests/data/fake-rehome).

The fake keeps VM state in a JSON file. With REHOME_SRC set to a checkout of
github.com/oreo1298/Disk-to-VM-Manager, it also runs every call through Rehome's own
argument parser. The `pull` test commits for real, to a local bare repo.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools" / "rehome" / "x2x-rehome.sh"
FAKE = ROOT / "tests" / "data" / "fake-rehome"

pytestmark = pytest.mark.skipif(
    not (shutil.which("genisoimage") or shutil.which("xorriso")) or not shutil.which("bash"),
    reason="needs bash and genisoimage or xorriso")


@pytest.fixture
def lab(tmp_path):
    env = dict(os.environ)
    env.update({
        "PATH": f"{FAKE}:{env['PATH']}",
        "FAKE_REHOME_STATE": str(tmp_path / "rehome.json"),
        "FAKE_SUDO_LOG": str(tmp_path / "sudo.log"),
        "X2X_LAB": str(tmp_path / "lab"),
        "X2X_REHOME_ALLOW_ROOT": "1",          # CI containers run as root; the real check is for the lab host
        "GIT_AUTHOR_NAME": "x2x test", "GIT_AUTHOR_EMAIL": "x2x@example.invalid",
        "GIT_COMMITTER_NAME": "x2x test", "GIT_COMMITTER_EMAIL": "x2x@example.invalid",
    })
    for iso in ("win-x86.iso", "win-x64.iso", "virtio.iso", "winpe.iso"):
        (tmp_path / iso).write_bytes(b"iso")

    class Lab:
        path = tmp_path

        def run(self, *args, ok=True):
            r = subprocess.run(["bash", str(SCRIPT), *args], env=env, cwd=tmp_path,
                               capture_output=True, text=True, timeout=120)
            if ok and r.returncode:
                raise AssertionError(f"{args}: rc={r.returncode}\n{r.stdout}\n{r.stderr}")
            if not ok:
                assert r.returncode != 0, f"{args} should have failed:\n{r.stdout}"
            return r

        def state(self):
            return json.loads((tmp_path / "rehome.json").read_text())

        def vm(self, name):
            return self.state()["vms"][name]

        def set_status(self, name, status):
            st = self.state()
            st["vms"][name]["status"] = status
            (tmp_path / "rehome.json").write_text(json.dumps(st))

    return Lab()


def _cds(v):
    return {c["id"]: c["file"] for c in v["cdroms"]}


def test_create_uses_the_lab_hardware_and_our_answer_file(lab):
    lab.run("create", "--role", "golden", "--arch", "x86", "--iso", "win-x86.iso", "--virtio", "virtio.iso")
    v = lab.vm("x2x-golden-x86")
    c = v["create"]
    for flag, val in (("--firmware", "bios"), ("--tpm", "none"), ("--disk-bus", "sata"),
                      ("--nic-model", "e1000"), ("--disk", "64G"), ("--memory", "4G")):
        assert c[c.index(flag) + 1] == val, flag
    assert "--unattended" not in c                   # our answer file, not Rehome's
    cds = _cds(v)
    assert cds["cd0"] == str(lab.path / "win-x86.iso") and cds["cd1"] == str(lab.path / "virtio.iso")
    ua = Path(cds["cd2"])
    assert ua.name == "x2x-unattend-x2x-golden-x86.iso" and ua.stat().st_size > 0
    assert v["status"] == "running" and "x2x-Throwaway-1!" in v["notes"]
    assert lab.run("create", "--role", "golden", "--arch", "x86", "--iso", "win-x86.iso",
                   "--virtio", "virtio.iso", ok=False).stderr.count("already exists") == 1


def test_checkpoints_revert_and_media_like_proxmox(lab):
    lab.run("create", "--role", "oracle", "--arch", "x64", "--iso", "win-x64.iso", "--virtio", "virtio.iso")
    vm = "x2x-oracle-x64"
    assert "shut it down first" in lab.run("prep", vm, ok=False).stderr
    lab.set_status(vm, "stopped")
    lab.run("prep", vm)
    v = lab.vm(vm)
    assert _cds(v) == {"cd0": ""} and v["boot"] == "disk0"

    lab.run("checkpoint", vm, "clean", "22H2 x64 Pro fully updated, no apps")
    assert "already has a checkpoint" in lab.run("checkpoint", vm, "clean", ok=False).stderr
    lab.set_status(vm, "saved")
    assert "discard-state" in lab.run("checkpoint", vm, "corpus", ok=False).stderr
    lab.set_status(vm, "stopped")

    lab.run("tools", vm)
    assert _cds(lab.vm(vm))["cd0"].endswith("/lab/iso/x2x-tools.iso")

    lab.run("winpe", vm, "winpe.iso", "win-x64.iso")
    v = lab.vm(vm)
    assert _cds(v) == {"cd0": str(lab.path / "winpe.iso"), "cd1": str(lab.path / "win-x64.iso")}
    assert v["boot"] == "cd0" and v["status"] == "running"
    assert ["console", vm] in lab.state()["calls"]

    lab.set_status(vm, "stopped")
    lab.run("revert", vm, "clean")
    v = lab.vm(vm)
    assert v["reverted_to"] == "clean" and _cds(v) == {"cd0": ""} and v["boot"] == "disk0"
    lab.run("revert", vm, "nope", ok=False)


def test_pull_mounts_as_root_and_commits_as_the_user(lab):
    lab.run("create", "--role", "golden", "--arch", "x86", "--iso", "win-x86.iso", "--virtio", "virtio.iso")
    vm = "x2x-golden-x86"
    assert "shut it down first" in lab.run("pull", vm, "out", ok=False).stderr
    lab.set_status(vm, "stopped")

    origin, repo = lab.path / "origin.git", lab.path / "checkout"
    subprocess.run(["git", "init", "-q", "--bare", str(origin)], check=True)
    subprocess.run(["git", "clone", "-q", str(origin), str(repo)], check=True, capture_output=True)
    (repo / "README.md").write_text("x\n")
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
    for cmd in (["add", "README.md"], ["commit", "-qm", "init"], ["push", "-q", "origin", "HEAD"]):
        subprocess.run(["git", "-C", str(repo), *cmd], check=True, env=env, capture_output=True)

    r = lab.run("pull", vm, "out/9101-clean", "--commit-repo", str(repo))
    sudo = (lab.path / "sudo.log").read_text()
    assert f"--image {lab.vm(vm)['disks'][0]['file']}" in sudo and "--commit" not in sudo
    assert "checksums ok" in r.stdout

    def tree(branch):
        return subprocess.run(["git", "-C", str(origin), "ls-tree", "-r", "--name-only", branch],
                              check=True, capture_output=True, text=True).stdout.split()
    label = "golden-x86-19045-pro-clean"
    assert {f"fixtures/{label}/{label}.zip", f"fixtures/{label}/{label}.sha256"} <= set(tree("fixtures"))
    assert "9101-clean/corpus-test.json" in tree("test-results")
