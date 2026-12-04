"""Build the new HKLM\\SYSTEM (DESIGN §6.3, §6.6, §8, §11).

Start from the x64 image's SYSTEM (copy-on-write Overlay). The x86 SYSTEM is
never carried wholesale: hardware enumeration, drivers, servicing state and
Windows' own service configuration are architecture-specific. What is carried,
into every control set of the target:

- the LSA boot key (x2x/plan/bootkey.py), so the transplanted SAM and SECURITY decrypt;
- machine identity and allowlisted settings (x2x/data/ownership-rules.json, "system");
- third-party user-mode services, with rewritten paths, plus their Safe Mode
  registration. Kernel drivers, svchost-hosted service DLLs, LSA packages,
  BootExecute programs and AppCertDlls are reported, not carried: a 32-bit
  binary can't load into the 64-bit kernel or a 64-bit process;
- start-type changes the user made to Windows services (baseline mode only);
- event-log sources, environment variables (PATH-like lists are merged item by
  item, the value type is kept), firewall rules and file shares: a three-way
  merge (source, x86 baseline, x64 target);
- MountedDevices from the source: same disks, same volumes, same drive letters;
- things that need a running Windows (system locale) are listed for the first-boot stage.

Optionally it arms the first-boot launcher in SYSTEM\\Setup (D-011).

"Added by the user" is decided against a baseline when there is one (a clean x86
SYSTEM of the same build: the golden VM fixture), else against the x64 image,
which is less precise; the report says which mode was used. Every decision is
recorded, sorted, for the plan.
"""
from __future__ import annotations

import json
import pkgutil
import re
from dataclasses import dataclass
from typing import Iterable, Optional

from x2x.core.rewrite import PathRewriter
from x2x.hive.regf import REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ, Value, name_key
from x2x.hive.tree import Graft, MemKey, Overlay
from x2x.hive.values import dword, enc_sz, multi, sz
from x2x.plan.bootkey import control_sets, current_control_set, transplant
from x2x.plan.software import _child_of, _join, _Lookup, _split, _value_of

SERVICE_DRIVER_MASK = 0x0F      # kernel 0x1, file system 0x2, adapter 0x4, recognizer 0x8
SERVICE_WIN32_MASK = 0x30       # own process 0x10, share process 0x20 (0x40 user service, 0x100 interactive: flags)
SERVICE_START_VALUES = ("Start", "DelayedAutostart")
SERVICE_VOLATILE_CHILDREN = frozenset({name_key("Enum")})

ENV_KEY = "Control\\Session Manager\\Environment"
# Windows-owned system variables: the x64 image's values stand.
ENV_WINDOWS = frozenset(name_key(n) for n in (
    "ComSpec", "DriverData", "NUMBER_OF_PROCESSORS", "OS", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL", "PROCESSOR_REVISION", "TEMP", "TMP", "USERNAME", "windir"))
# ';'-separated lists: the target's items stay, the source's extra items are appended.
ENV_LISTS = frozenset(name_key(n) for n in ("Path", "PATHEXT", "PSModulePath"))

FIREWALL_RULES = "Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules"
SHARES = "Services\\LanmanServer\\Shares"
LSA_PACKAGE_LISTS = ("Authentication Packages", "Notification Packages", "Security Packages")
SAFEBOOT = ("Control\\SafeBoot\\Minimal", "Control\\SafeBoot\\Network")

# First-boot launcher (DESIGN §11, D-011). UNTESTED-ON-WINDOWS until TR-003.
SETUP_VALUES = ("CmdLine", "SetupType", "SystemSetupInProgress", "OOBEInProgress", "SetupPhase")

_VAR = re.compile(r"%([^%;]+)%")


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SysRule:
    path: str                         # control-set-relative
    kind: str                         # identity | setting
    values: Optional[frozenset] = None
    subtree: bool = False
    why: str = ""

    def covers(self, name: str) -> bool:
        return self.values is None or name_key(name) in self.values


def load_rules(data: Optional[dict] = None) -> list[SysRule]:
    if data is None:
        raw = pkgutil.get_data("x2x", "data/ownership-rules.json")
        if raw is None:
            raise FileNotFoundError("x2x/data/ownership-rules.json")
        data = json.loads(raw.decode("utf-8"))
    out = []
    for r in data["system"]:
        if r["rule"] not in ("identity", "setting"):
            raise ValueError(f"system rule {r['path']}: unknown rule {r['rule']!r}")
        vals = r.get("values")
        out.append(SysRule(r["path"], r["rule"], frozenset(name_key(v) for v in vals) if vals is not None else None,
                           bool(r.get("subtree", False)), r.get("why", "")))
    return out


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _same(a: Optional[Value], b: Optional[Value]) -> bool:
    return a is not None and b is not None and (a.type, a.data) == (b.type, b.data)


def _int(v: Optional[Value]) -> Optional[int]:
    return dword(v.data) if v is not None and v.type == REG_DWORD else None


def _text(v: Optional[Value]) -> Optional[str]:
    return sz(v.data) if v is not None and v.type in (REG_SZ, REG_EXPAND_SZ) else None


def _items(v: Optional[Value]) -> list[str]:
    if v is None:
        return []
    if v.type == REG_MULTI_SZ:
        return [x for x in multi(v.data) if x]
    t = _text(v)
    return [x for x in t.split() if x] if t is not None else []


def _key_of(items: Iterable[str]) -> set[str]:
    return {name_key(x) for x in items}


def _sorted(rows: list[dict], *fields: str) -> list[dict]:
    return sorted(rows, key=lambda r: tuple(str(r.get(f, "")).lower() for f in fields))


# ---------------------------------------------------------------------------
# The build
# ---------------------------------------------------------------------------

class SystemBuild:
    def __init__(self, src_root, target_root, *, baseline_root=None, rewriter: Optional[PathRewriter] = None,
                 rules: Optional[list[SysRule]] = None, timestamp: int = 0, boot_key: bool = True,
                 launcher: Optional[str] = None):
        self.src_root = src_root
        self.tgt_root = target_root
        self.src = _Lookup(self._cs_node(src_root, "source"))
        self.tgt = _Lookup(self._cs_node(target_root, "target"))
        self.base = _Lookup(self._cs_node(baseline_root, "baseline")) if baseline_root is not None else None
        self.tcs = [cs for cs in control_sets(target_root) if _child_of(target_root, cs) is not None]
        self.rw = rewriter
        self.rules = rules if rules is not None else load_rules()
        self.ts = timestamp
        self.boot_key = boot_key
        self.launcher = launcher
        self.out = Overlay(target_root)
        self.ops: list[dict] = []
        self.rewrites: list[dict] = []
        self.binary_mentions: list[dict] = []
        self.not_carried: list[dict] = []
        self.conflicts: list[dict] = []
        self.first_boot: list[dict] = []
        self.warnings: list[str] = []
        self._uncertain: dict[tuple[str, str], list[str]] = {}

    @staticmethod
    def _cs_node(root, what: str):
        cs = current_control_set(root)
        node = _child_of(root, cs)
        if node is None:
            raise ValueError(f"{what} SYSTEM: Select\\Current names {cs}, which doesn't exist")
        return node

    # -- public -------------------------------------------------------------------
    def run(self) -> tuple[Overlay, dict]:
        report: dict = {"mode": "baseline" if self.base else "target-as-baseline", "control_sets": list(self.tcs)}
        if self.boot_key:
            report["boot_key"] = transplant(self.src_root, self.out)
        self._settings()
        self._services()
        self._event_log()
        self._environment()
        for rel, kind in ((FIREWALL_RULES, "firewall_rule"), (SHARES, "share"), (SHARES + "\\Security", "share_security")):
            self._merge_values(rel, kind)
        self._plugins()
        self._locale()
        self._mounted_devices()
        if self.launcher is not None:
            report["setup_state"] = self._arm_launcher(self.launcher)
        for (kind, key), names in sorted(self._uncertain.items()):
            self.not_carried.append({"kind": kind, "key": key, "values": sorted(names, key=str.lower),
                                     "reason": "differs_from_target_no_baseline"})
        report.update({
            "ops": _sorted(self.ops, "key", "value", "op"),
            "rewrites": _sorted(self.rewrites, "key", "value"),
            "binary_mentions": _sorted(self.binary_mentions, "key", "value"),
            "not_carried": _sorted(self.not_carried, "kind", "key", "name", "value"),
            "conflicts": _sorted(self.conflicts, "key", "value"),
            "first_boot": _sorted(self.first_boot, "action"),
            "warnings": sorted(self.warnings),
        })
        return self.out, report

    # -- values and output tree ---------------------------------------------------
    def _rv(self, rel: str, v: Value, record: bool) -> Value:
        if self.rw is None:
            return v
        new, r = self.rw.rewrite_value(v.type, v.data)
        if record:
            if r.changes:
                self.rewrites.append({"key": rel, "value": v.name, "changes": [c.as_dict() for c in r.changes]})
            if r.skipped:
                self.binary_mentions.append({"key": rel, "value": v.name, "notes": list(r.skipped)})
        return Value(v.name, v.type, new) if new is not None else v

    def _node(self, cs: str, rel: str):
        """Writable node at <cs>\\rel in the output, creating keys with the source key's SD where it has one."""
        node = self.out.child(cs)
        parts = _split(rel)
        for i, part in enumerate(parts):
            c = node.child(part)
            if c is None:
                s = self.src.get("\\".join(parts[:i + 1]))
                c = node.put(MemKey(part, sd=s.sd if s is not None else node.sd,
                                    timestamp=s.timestamp if s is not None else self.ts))
            elif not isinstance(c, (Overlay, MemKey)):
                c = node.put(Overlay(c))
            node = c
        return node

    def _set(self, rel: str, v: Value) -> None:
        for cs in self.tcs:
            self._node(cs, rel).set_value(v.name, v.type, v.data)

    def _graft(self, rel: str, snode, skip_children: frozenset = frozenset()) -> tuple[int, int]:
        """Carry the source subtree at rel (values rewritten) into every control set."""
        keys = vals = 0
        stack = [(snode, rel)]
        while stack:
            k, p = stack.pop()
            keys += 1
            for v in k.iter_values():
                vals += 1
                self._rv(p, v, record=True)
            for c in k.iter_children():
                if k is snode and name_key(c.name) in skip_children:
                    continue
                stack.append((c, _join(p, c.name)))

        def fn(path: str, v: Value) -> Value:
            return self._rv(_join(rel, path), v, record=False)

        def skip(path: str) -> bool:
            return "\\" not in path and name_key(path) in skip_children

        parts = _split(rel)
        for cs in self.tcs:
            parent = self._node(cs, "\\".join(parts[:-1]))
            parent.put(Graft(snode, fn if self.rw else None, name=parts[-1], skip=skip))
        return keys, vals

    # -- settings -----------------------------------------------------------------
    def _settings(self) -> None:
        for rule in self.rules:
            snode = self.src.get(rule.path)
            if snode is None:
                continue
            stack = [(rule.path, snode)]
            while stack:
                rel, sk = stack.pop()
                tmap = _Lookup.values(self.tgt.get(rel))
                bmap = _Lookup.values(self.base.get(rel) if self.base else None)
                for v in sk.iter_values():
                    if not rule.covers(v.name):
                        continue
                    nv = self._rv(rel, v, record=False)
                    if _same(tmap.get(name_key(v.name)), nv):
                        continue
                    if rule.kind == "setting" and self.base is not None and _same(bmap.get(name_key(v.name)), v):
                        continue                                   # not changed by the user: x64's default stands
                    self._rv(rel, v, record=True)
                    self._set(rel, nv)
                    self.ops.append({"op": "set_value", "key": rel, "value": v.name, "reason": rule.kind})
                if rule.subtree:
                    stack.extend((_join(rel, c.name), c) for c in sk.iter_children())

    # -- services -----------------------------------------------------------------
    def _services(self) -> None:
        ssvc = self.src.get("Services")
        if ssvc is None:
            return
        tkids = self.tgt.children(self.tgt.get("Services")) if self.tgt.get("Services") is not None else {}
        bsvc = self.base.get("Services") if self.base else None
        bkids = self.base.children(bsvc) if (self.base and bsvc is not None) else {}
        carried: dict[str, object] = {}
        for svc in sorted(ssvc.iter_children(), key=lambda c: c.name.lower()):
            k, rel = name_key(svc.name), f"Services\\{svc.name}"
            if name_key(svc.name) == name_key("EventLog"):
                continue                                           # sources handled in _event_log
            if k in tkids:
                self._service_start(rel, svc, tkids[k], bkids.get(k))
                continue
            if self.base is not None and k in bkids:
                self.not_carried.append({"kind": "service", "name": svc.name, "reason": "windows_x86_only"})
                continue
            typ = _int(_value_of(svc, "Type"))
            image = _text(_value_of(svc, "ImagePath"))
            params = _child_of(svc, "Parameters")
            dll = _text(_value_of(svc, "ServiceDll")) or _text(_value_of(params, "ServiceDll"))
            if typ is not None and typ & SERVICE_DRIVER_MASK:
                self.not_carried.append({"kind": "driver", "name": svc.name, "image": image or "",
                                         "start": _int(_value_of(svc, "Start")), "reason": "driver.kernel_x86"})
                continue
            if dll or (image and "svchost.exe" in image.lower()):
                self.not_carried.append({"kind": "service", "name": svc.name, "image": dll or image or "",
                                         "reason": "service.svchost_dll"})
                continue
            if typ is not None and not typ & SERVICE_WIN32_MASK:
                self.not_carried.append({"kind": "service", "name": svc.name, "type": typ, "reason": "unknown_type"})
                continue
            if typ is not None and not image:
                self.not_carried.append({"kind": "service", "name": svc.name, "reason": "no_image_path"})
                continue
            keys, vals = self._graft(rel, svc, SERVICE_VOLATILE_CHILDREN)
            op = {"op": "carry_service" if typ is not None else "carry_service_key", "key": rel,
                  "keys": keys, "values": vals}
            if image:
                after = self._rv(rel, Value("ImagePath", REG_EXPAND_SZ, enc_sz(image)), record=False)
                op["image_path"] = sz(after.data)
            self.ops.append(op)
            carried[k] = svc
        self._service_deps(carried, tkids)
        self._safeboot(carried)

    def _service_start(self, rel: str, svc, tnode, bnode) -> None:
        """A Windows service the image has too: carry a start-type change the user made."""
        typ = _int(_value_of(svc, "Type"))
        if typ is None or typ & SERVICE_DRIVER_MASK or not typ & SERVICE_WIN32_MASK:
            return
        for name in SERVICE_START_VALUES:
            sv, tv = _value_of(svc, name), _value_of(tnode, name)
            if sv is None or _same(sv, tv):
                continue
            if self.base is None:
                self._uncertain.setdefault(("service_start", rel), []).append(name)
                continue
            bv = _value_of(bnode, name)
            if _same(sv, bv):
                continue                                           # x64 default differs; user didn't change it
            if bv is not None and (_same(bv, tv) or (tv is None and name == "DelayedAutostart")):
                self._set(rel, sv)
                self.ops.append({"op": "set_value", "key": rel, "value": name, "reason": "service_start_changed"})
            else:
                self.conflicts.append({"key": rel, "value": name, "reason": "changed by the user and differs in x64"})

    def _service_deps(self, carried: dict, tkids: dict) -> None:
        for k, svc in sorted(carried.items()):
            for dep in _items(_value_of(svc, "DependOnService")):
                if name_key(dep) not in tkids and name_key(dep) not in carried:
                    self.warnings.append(f"service {svc.name} depends on {dep}, which isn't carried: it won't start")

    def _safeboot(self, carried: dict) -> None:
        for base in SAFEBOOT:
            for k, svc in sorted(carried.items()):
                rel = f"{base}\\{svc.name}"
                s = self.src.get(rel)
                if s is not None and self.tgt.get(rel) is None:
                    self._graft(rel, s)
                    self.ops.append({"op": "carry_safeboot", "key": rel})

    # -- event log ----------------------------------------------------------------
    def _event_log(self) -> None:
        slog = self.src.get("Services\\EventLog")
        if slog is None:
            return
        for log in sorted(slog.iter_children(), key=lambda c: c.name.lower()):
            lrel = f"Services\\EventLog\\{log.name}"
            tlog = self.tgt.get(lrel)
            blog = self.base.get(lrel) if self.base else None
            if tlog is None:
                if blog is not None:
                    self.not_carried.append({"kind": "event_log", "name": log.name, "reason": "windows_x86_only"})
                    continue
                keys, vals = self._graft(lrel, log)
                self.ops.append({"op": "carry_event_log", "key": lrel, "keys": keys, "values": vals})
                continue
            tk = self.tgt.children(tlog)
            bk = self.base.children(blog) if (self.base and blog is not None) else {}
            for src in sorted(log.iter_children(), key=lambda c: c.name.lower()):
                k = name_key(src.name)
                if k in tk or k in bk:
                    continue                                       # Windows' (x64 has it, or x86-only Windows source)
                rel = f"{lrel}\\{src.name}"
                keys, vals = self._graft(rel, src)
                self.ops.append({"op": "carry_event_source", "key": rel, "keys": keys, "values": vals})

    # -- environment --------------------------------------------------------------
    def _env_map(self) -> dict[str, str]:
        m = {"SYSTEMROOT": "C:\\Windows", "WINDIR": "C:\\Windows", "SYSTEMDRIVE": "C:"}
        if self.rw is not None:
            m.update({k: val for k, (_, val) in self.rw.tenv.items()})
        return m

    def _norm_item(self, item: str, env: dict[str, str]) -> str:
        s = item.strip().strip('"')
        for _ in range(4):
            n = _VAR.sub(lambda m: env.get(m.group(1).upper(), m.group(0)), s)
            if n == s:
                break
            s = n
        return s.rstrip("\\").lower()

    def _environment(self) -> None:
        snode = self.src.get(ENV_KEY)
        if snode is None:
            return
        tmap = _Lookup.values(self.tgt.get(ENV_KEY))
        bmap = _Lookup.values(self.base.get(ENV_KEY) if self.base else None)
        for v in sorted(snode.iter_values(), key=lambda x: x.name.lower()):
            k = name_key(v.name)
            tv, bv = tmap.get(k), bmap.get(k)
            if k in ENV_WINDOWS:
                if tv is not None and not _same(tv, v):
                    self.not_carried.append({"kind": "environment", "key": ENV_KEY, "value": v.name,
                                             "reason": "windows_owned"})
                continue
            if k in ENV_LISTS and v.type in (REG_SZ, REG_EXPAND_SZ):
                self._env_list(v, tv, bv)
            else:
                self._three_way(ENV_KEY, v, tv, bv, "environment")

    def _env_list(self, v: Value, tv: Optional[Value], bv: Optional[Value]) -> None:
        env = self._env_map()
        nv = self._rv(ENV_KEY, v, record=False)
        target = _text(tv) or ""
        have = {self._norm_item(x, env) for x in target.split(";") if x.strip()}
        windows_only = {self._norm_item(x, env) for x in (_text(bv) or "").split(";") if x.strip()} if self.base else set()
        added = []
        for item in (_text(nv) or "").split(";"):
            n = self._norm_item(item, env)
            if not item.strip() or n in have or n in windows_only:
                continue
            have.add(n)
            added.append(item.strip())
        if not added:
            return
        self._rv(ENV_KEY, v, record=True)
        joined = (target.rstrip(";") + ";" if target.strip() else "") + ";".join(added)
        vtype = tv.type if tv is not None and tv.type in (REG_SZ, REG_EXPAND_SZ) else v.type
        self._set(ENV_KEY, Value(v.name, vtype, enc_sz(joined)))
        self.ops.append({"op": "append_list", "key": ENV_KEY, "value": v.name, "added": added})

    # -- generic three-way value merge ---------------------------------------------
    def _three_way(self, rel: str, v: Value, tv: Optional[Value], bv: Optional[Value], kind: str) -> None:
        nv = self._rv(rel, v, record=False)
        if _same(tv, nv):
            return
        if tv is None:
            if self.base is not None and bv is not None:
                self.not_carried.append({"kind": kind, "key": rel, "value": v.name, "reason": "windows_x86_only"})
                return
            self._rv(rel, v, record=True)
            self._set(rel, nv)
            self.ops.append({"op": "add_value", "key": rel, "value": v.name, "reason": kind})
            return
        if self.base is None:
            self._uncertain.setdefault((kind, rel), []).append(v.name)
            return
        if _same(bv, v):
            return                                                 # unchanged by the user; x64's value stands
        if bv is not None and _same(bv, tv):
            self._rv(rel, v, record=True)
            self._set(rel, nv)
            self.ops.append({"op": "set_value", "key": rel, "value": v.name, "reason": f"{kind}_changed"})
            return
        self.conflicts.append({"key": rel, "value": v.name, "reason": "changed by the user and differs in x64"})

    def _merge_values(self, rel: str, kind: str) -> None:
        snode = self.src.get(rel)
        if snode is None:
            return
        tmap = _Lookup.values(self.tgt.get(rel))
        bmap = _Lookup.values(self.base.get(rel) if self.base else None)
        for v in sorted(snode.iter_values(), key=lambda x: x.name.lower()):
            self._three_way(rel, v, tmap.get(name_key(v.name)), bmap.get(name_key(v.name)), kind)

    # -- plug-ins that can't cross ------------------------------------------------
    def _plugins(self) -> None:
        checks = [("Control\\Lsa", n, "inproc.lsa_package") for n in LSA_PACKAGE_LISTS]
        checks.append(("Control\\Session Manager", "BootExecute", "native.boot_execute"))
        for rel, name, reason in checks:
            sv = _value_of(self.src.get(rel), name)
            known = _key_of(_items(_value_of(self.tgt.get(rel), name)))
            if self.base:
                known |= _key_of(_items(_value_of(self.base.get(rel), name)))
            extra = [x for x in _items(sv) if name_key(x) not in known]
            if extra:
                self.not_carried.append({"kind": "plugin", "key": rel, "value": name, "items": extra, "reason": reason})
        app_cert = self.src.get("Control\\Session Manager\\AppCertDlls")
        if app_cert is not None:
            names = [v.name for v in app_cert.iter_values() if v.name]
            if names:
                self.not_carried.append({"kind": "plugin", "key": "Control\\Session Manager\\AppCertDlls",
                                         "items": sorted(names, key=str.lower), "reason": "inproc.appcert_dll"})

    # -- locale -------------------------------------------------------------------
    def _locale(self) -> None:
        def get(lookup, rel, name):
            return _text(_value_of(lookup.get(rel), name)) if lookup is not None else None
        s_inst, t_inst = get(self.src, "Control\\Nls\\Language", "InstallLanguage"), get(self.tgt, "Control\\Nls\\Language", "InstallLanguage")
        if s_inst and t_inst and s_inst.lower() != t_inst.lower():
            self.warnings.append(f"install language differs: source {s_inst}, x64 image {t_inst} "
                                 "(Windows UI language and MUI resources follow the image)")
        s_loc, t_loc = get(self.src, "Control\\Nls\\Locale", ""), get(self.tgt, "Control\\Nls\\Locale", "")
        s_acp, t_acp = get(self.src, "Control\\Nls\\CodePage", "ACP"), get(self.tgt, "Control\\Nls\\CodePage", "ACP")
        if (s_loc and t_loc and s_loc.lower() != t_loc.lower()) or (s_acp and t_acp and s_acp != t_acp):
            # Changing the system locale also swaps fonts and NLS tables: done with Set-WinSystemLocale at first boot.
            self.first_boot.append({"action": "set_system_locale", "lcid": s_loc or "", "acp": s_acp or ""})

    # -- MountedDevices (hive root, not per control set) ---------------------------
    def _mounted_devices(self) -> None:
        s = _child_of(self.src_root, "MountedDevices")
        if s is None:
            return
        t = _child_of(self.tgt_root, "MountedDevices")
        node = self.out.child("MountedDevices")
        if node is None:
            node = self.out.put(MemKey("MountedDevices", sd=s.sd, timestamp=s.timestamp))
        n = 0
        for v in s.iter_values():
            if not _same(node.value(v.name), v):
                node.set_value(v.name, v.type, v.data)
                n += 1
        kept = sum(1 for v in t.iter_values() if _value_of(s, v.name) is None) if t is not None else 0
        self.ops.append({"op": "mounted_devices", "key": "MountedDevices", "set": n, "target_only_kept": kept})

    # -- first-boot launcher ------------------------------------------------------
    def _arm_launcher(self, cmdline: str) -> dict:
        """SYSTEM\\Setup: run `cmdline` as SYSTEM before logon instead of the image's specialize/OOBE (D-011).

        UNTESTED-ON-WINDOWS: TR-003 confirms the boot sequence.
        """
        setup = self.out.child("Setup")
        if setup is None:
            raise ValueError("target SYSTEM has no Setup key: not a Windows image SYSTEM hive")
        before = {}
        for name in SETUP_VALUES:
            v = setup.value(name)
            before[name] = (_text(v) if v is not None and v.type in (REG_SZ, REG_EXPAND_SZ) else _int(v))
        setup.set_value("CmdLine", REG_SZ, enc_sz(cmdline))
        for name, val in (("SetupType", 2), ("SystemSetupInProgress", 1), ("OOBEInProgress", 0), ("SetupPhase", 0)):
            setup.set_value(name, REG_DWORD, val.to_bytes(4, "little"))
        after = {"CmdLine": cmdline, "SetupType": 2, "SystemSetupInProgress": 1, "OOBEInProgress": 0, "SetupPhase": 0}
        self.ops.append({"op": "arm_firstboot", "key": "Setup", "cmdline": cmdline})
        return {"before": before, "after": after}
