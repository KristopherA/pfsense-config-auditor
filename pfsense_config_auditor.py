#!/usr/bin/env python3
"""pfsense_config_auditor.py - offline, read-only audit of a pfSense config.xml export.

Standard library only. Reads one file, never connects to a firewall, and never
writes password hashes, private keys or pre-shared keys to the report.
"""
import argparse
import datetime
import hashlib
import ipaddress
import os
import re
import sys
import xml.etree.ElementTree as ET

VERSION = "0.1.0"
DEFAULTS = {"ADMIN_PORTS": "22,80,443", "WAN_INTERFACES": "wan",
            "STALE_DAYS": "0", "BROAD_PREFIX_MAX": "8"}
SEVERITY = {"F1": "HIGH", "F2": "HIGH", "F3": "MEDIUM", "F4": "HIGH", "F5": "MEDIUM",
            "F6": "LOW", "F7": "LOW", "F8": "LOW", "F9": "MEDIUM", "F10": "LOW"}
TITLES = {"F1": "Broad allow", "F2": "Broad allow on WAN", "F3": "Broad network",
          "F4": "WAN-exposed admin port", "F5": "WAN-exposed web admin",
          "F6": "Unused alias", "F7": "Disabled rule", "F8": "Stale rule",
          "F9": "Shadowed rule", "F10": "Duplicate rule"}
SEV_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
STALE_WORDS = ("temp", "test", "old")
MAX_BYTES = 50 * 1024 * 1024


class InputError(Exception):
    pass


def load_settings(path):
    s = dict(DEFAULTS)
    if path:
        try:
            with open(path, encoding="utf-8") as fh:
                lines = fh.read().splitlines()
        except OSError as exc:
            raise InputError("cannot read config file: %s" % exc.strerror)
        for n, line in enumerate(lines, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                raise InputError("config line %d is not key=value" % n)
            k, v = (x.strip() for x in line.split("=", 1))
            if k not in DEFAULTS:
                raise InputError("config line %d: unknown setting %s" % (n, k))
            s[k] = v
    try:
        ports = sorted({int(p) for p in s["ADMIN_PORTS"].split(",") if p.strip()})
        stale = int(s["STALE_DAYS"])
        broad = int(s["BROAD_PREFIX_MAX"])
    except ValueError:
        raise InputError("ADMIN_PORTS, STALE_DAYS and BROAD_PREFIX_MAX must be numbers")
    if not ports or any(p < 1 or p > 65535 for p in ports) or stale < 0 or not 0 <= broad <= 32:
        raise InputError("a setting value is out of range")
    wan = {w.strip() for w in s["WAN_INTERFACES"].split(",") if w.strip()}
    return {"admin_ports": ports, "wan": wan, "stale_days": stale, "broad": broad}


def text(el, tag, default=""):
    v = el.findtext(tag)
    return v.strip() if v and v.strip() else default


def parse_ports(spec):
    """Return (lo, hi) or None for 'any'. Alias names return the string."""
    if not spec:
        return None
    m = re.fullmatch(r"(\d+)(?:[:-](\d+))?", spec)
    if m:
        a = int(m.group(1))
        b = int(m.group(2) or a)
        return (min(a, b), max(a, b))
    return spec


def endpoint(rule, side):
    el = rule.find(side)
    if el is None or el.find("any") is not None:
        return {"kind": "any", "value": "any", "not": False}
    neg = el.find("not") is not None
    if el.find("network") is not None:
        return {"kind": "net", "value": text(el, "network"), "not": neg}
    addr = text(el, "address")
    kind = "addr"
    if addr and "/" not in addr:
        try:
            ipaddress.ip_address(addr)
        except ValueError:
            kind = "alias"
    elif "/" in addr:
        kind = "addr"
    return {"kind": kind, "value": addr or "?", "not": neg,
            "port": text(el, "port")}


def net_of(value):
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def read_rule(el, index, kind):
    src, dst = endpoint(el, "source"), endpoint(el, "destination")
    ifaces = [i for i in re.split(r"[,\s]+", text(el, "interface")) if i]
    return {
        "index": index, "kind": kind, "el": el,
        "action": text(el, "type", "pass") if kind == "filter" else "pass",
        "ifaces": ifaces,
        "floating": el.find("floating") is not None,
        "proto": text(el, "protocol", "any").lower(),
        "src": src, "dst": dst,
        "dport": parse_ports(text(el.find("destination"), "port") if el.find("destination") is not None else ""),
        "disabled": el.find("disabled") is not None,
        "descr": text(el, "descr"),
        "tracker": text(el, "tracker"),
    }


def label(r):
    name = r["descr"] or "(no description)"
    where = "NAT port forward" if r["kind"] == "nat" else "rule"
    out = '%s #%d "%s"' % (where, r["index"], name)
    if r["tracker"]:
        out += " tracker %s" % r["tracker"]
    if r["ifaces"]:
        out += " interface %s" % ",".join(r["ifaces"])
    return out



class Auditor:
    def __init__(self, root, settings):
        self.root, self.s = root, settings
        self.findings, self.skipped = [], []
        self.aliases = {}
        for a in root.findall("./aliases/alias"):
            n = text(a, "name")
            if n:
                self.aliases[n] = a
        self.rules = [read_rule(e, i, "filter")
                      for i, e in enumerate(root.findall("./filter/rule"), 1)]
        self.nat = [read_rule(e, i, "nat")
                    for i, e in enumerate(root.findall("./nat/rule"), 1)]

    def add(self, check, item, reason, severity=None):
        self.findings.append({"check": check, "severity": severity or SEVERITY[check],
                              "item": item, "reason": reason})

    def is_wan(self, r):
        return any(i in self.s["wan"] for i in r["ifaces"])

    def resolve_port(self, p):
        if isinstance(p, str) and p in self.aliases:
            a = self.aliases[p]
            if text(a, "type") == "port":
                vals = text(a, "address").split()
                ranges = [parse_ports(v) for v in vals]
                if ranges and all(isinstance(x, tuple) for x in ranges):
                    return (min(x[0] for x in ranges), max(x[1] for x in ranges))
        return p

    def admin_ports_in(self, p):
        p = self.resolve_port(p)
        if p is None or isinstance(p, str):
            return []
        return [a for a in self.s["admin_ports"] if p[0] <= a <= p[1]]

    # ---- endpoint coverage for F9/F10 ----
    def members(self, e, depth=0):
        """Expand an endpoint to a set of comparable members, or None if unknown."""
        if e["not"]:
            return None
        if e["kind"] == "any":
            return "ANY"
        v = e["value"]
        if e["kind"] == "alias" or (e["kind"] == "net" and net_of(v) is None and v in self.aliases):
            if depth > 5 or v not in self.aliases:
                return None
            out = set()
            for m in text(self.aliases[v], "address").split():
                n = net_of(m)
                out.add(n if n is not None else m)
            return out
        if e["kind"] == "net" and v in ("any",):
            return "ANY"
        n = net_of(v) if e["kind"] == "addr" else None
        if n is not None:
            return {n}
        return {v}  # interface network such as "lan" or "wanip", or an unresolvable name

    @staticmethod
    def member_covers(a, b):
        if isinstance(a, str) or isinstance(b, str):
            return a == b
        return a.version == b.version and b.subnet_of(a)

    def ep_covers(self, a, b):
        ma, mb = self.members(a), self.members(b)
        if ma is None or mb is None:
            return False
        if ma == "ANY":
            return True
        if mb == "ANY":
            return False
        return all(any(self.member_covers(x, y) for x in ma) for y in mb)

    def ep_equal(self, a, b):
        return a["kind"] == b["kind"] and a["value"] == b["value"] and a["not"] == b["not"]

    @staticmethod
    def proto_covers(a, b):
        if a == "any" or a == b:
            return True
        return a == "tcp/udp" and b in ("tcp", "udp")

    def port_covers(self, a, b):
        a, b = self.resolve_port(a), self.resolve_port(b)
        if a is None:
            return True
        if b is None:
            return False
        if isinstance(a, str) or isinstance(b, str):
            return a == b
        return a[0] <= b[0] and b[1] <= a[1]

    def covers(self, a, b):
        return (self.proto_covers(a["proto"], b["proto"]) and self.ep_covers(a["src"], b["src"])
                and self.ep_covers(a["dst"], b["dst"]) and self.port_covers(a["dport"], b["dport"]))

    def same(self, a, b):
        return (a["action"] == b["action"] and a["proto"] == b["proto"]
                and self.ep_equal(a["src"], b["src"]) and self.ep_equal(a["dst"], b["dst"])
                and a["dport"] == b["dport"])

    # ---- checks ----
    def run(self):
        active = [r for r in self.rules if not r["disabled"]]
        for r in self.rules:
            passed = r["action"] == "pass"
            src_any = r["src"]["kind"] == "any" and not r["src"]["not"]
            dst_any = r["dst"]["kind"] == "any" and not r["dst"]["not"]
            if passed and r["proto"] == "any" and src_any and dst_any:
                self.add("F1", label(r), "pass rule with protocol any, source any and destination any")
            if passed and src_any and dst_any and self.is_wan(r):
                self.add("F2", label(r), "pass rule on a WAN interface with source any and destination any")
            if passed:
                for side in ("src", "dst"):
                    e = r[side]
                    n = net_of(e["value"]) if e["kind"] == "addr" and not e["not"] else None
                    if n is not None and n.prefixlen <= self.s["broad"]:
                        self.add("F3", label(r), "%s %s has prefix /%d (/%d or shorter is broad)" % (
                            "source" if side == "src" else "destination", e["value"], n.prefixlen, self.s["broad"]))
            if passed and src_any and self.is_wan(r):
                hit = self.admin_ports_in(r["dport"])
                if hit:
                    self.add("F4", label(r), "WAN pass rule from source any allows admin port(s) %s"
                             % ",".join(map(str, hit)))
            if r["disabled"]:
                self.add("F7", label(r), "rule is disabled")
            words = [w for w in STALE_WORDS if w in r["descr"].lower()]
            if r["disabled"] or words:
                why = []
                if r["disabled"]:
                    why.append("rule is disabled")
                if words:
                    why.append("description contains %s" % ", ".join('"%s"' % w for w in words))
                self.add("F8", label(r), "; ".join(why))
            elif self.s["stale_days"] > 0:
                self.check_age(r)
        for n in self.nat:
            if n["disabled"] or not self.is_wan(n):
                continue
            hit = sorted(set(self.admin_ports_in(n["dport"]) + self.admin_ports_in(
                parse_ports(text(n["el"], "local-port")))))
            if hit:
                self.add("F4", label(n), "WAN port forward to admin port(s) %s (target %s)"
                         % (",".join(map(str, hit)), text(n["el"], "target", "?")))
        self.check_f5(active)
        self.check_f6()
        self.check_shadow_dup(active)
        return self

    def check_age(self, r):
        t = r["el"].findtext("./created/time") or r["el"].findtext("./updated/time")
        if not t or not t.strip().isdigit():
            return
        age = (datetime.datetime.now(datetime.timezone.utc)
               - datetime.datetime.fromtimestamp(int(t), datetime.timezone.utc)).days
        if age > self.s["stale_days"]:
            self.add("F8", label(r), "rule timestamp is %d days old (STALE_DAYS=%d)" % (age, self.s["stale_days"]))

    def check_f5(self, active):
        sysel = self.root.find("system")
        if sysel is None:
            return
        services = []
        wg = sysel.find("webgui")
        if wg is not None:
            services.append(("web GUI", int(text(wg, "port", "443" if text(wg, "protocol") == "https" else "80"))
                             if text(wg, "port", "443").isdigit() else 443))
        ssh = sysel.find("ssh")
        if ssh is not None and (ssh.find("enable") is not None or text(ssh, "enable")):
            p = text(ssh, "port", "22")
            services.append(("SSH", int(p) if p.isdigit() else 22))
        for r in active:
            if r["action"] != "pass" or not self.is_wan(r) or r["src"]["not"]:
                continue
            dp = self.resolve_port(r["dport"])
            for name, port in services:
                if dp is None or (isinstance(dp, tuple) and dp[0] <= port <= dp[1]):
                    self.add("F5", label(r), "WAN pass rule can reach the %s (port %d), which is enabled"
                             % (name, port))

    def check_f6(self):
        if not self.aliases:
            return
        used = set()
        containers = [self.root.find(p) for p in ("filter", "nat", "dnshaper", "dnsmasq", "unbound")]
        for c in containers:
            if c is None:
                continue
            for el in c.iter():
                if el.text and el.text.strip():
                    used.update(el.text.split())
        for n, a in self.aliases.items():
            for el in a.iter():
                if el.tag != "name" and el.text:
                    used.update(re.split(r"[\s|]+", el.text))
        for n in sorted(self.aliases):
            if n not in used:
                self.add("F6", 'alias "%s"' % n, "alias is not used by any rule, NAT rule or other alias")

    def check_shadow_dup(self, active):
        groups = {}
        for r in active:
            for i in r["ifaces"] or ["(floating)" if r["floating"] else "(none)"]:
                groups.setdefault(i, []).append(r)
        seen_dup, shadow = set(), {}
        for iface in sorted(groups):
            rs = groups[iface]
            for j, later in enumerate(rs):
                for earlier in rs[:j]:
                    if later["index"] in seen_dup or earlier["index"] in seen_dup:
                        dup = self.same(earlier, later)
                    else:
                        dup = self.same(earlier, later)
                    if dup:
                        if later["index"] not in seen_dup:
                            seen_dup.add(later["index"])
                            self.add("F10", label(later), "duplicate of %s on interface %s"
                                     % (label(earlier), iface))
                        break
                    if self.covers(earlier, later):
                        opposite = earlier["action"] != later["action"]
                        prev = shadow.get(later["index"])
                        # Keep the first covering rule, unless a later one has the opposite action.
                        if prev is None or (opposite and not prev[1]):
                            shadow[later["index"]] = (iface, opposite, earlier, later)
                        if opposite:
                            break
        for iface, opposite, earlier, later in shadow.values():
            if later["index"] in seen_dup:
                continue
            self.add("F9", label(later),
                     "covered by earlier %s %s on interface %s%s" % (
                         earlier["action"], label(earlier), iface,
                         " with the opposite action" if opposite else ""),
                     "HIGH" if opposite else "MEDIUM")


def ascii_safe(s):
    return s.encode("ascii", "replace").decode("ascii")


def build_report(path, digest, cfgver, findings, skipped, settings):
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    L = ["PFSENSE CONFIG AUDIT REPORT", "=" * 27,
         "Input file:     %s" % os.path.basename(path),
         "Input SHA-256:  %s" % digest,
         "Config version: %s" % cfgver,
         "Run time:       %s" % now,
         "Script version: pfsense_config_auditor.py %s" % VERSION,
         "Settings:       ADMIN_PORTS=%s WAN_INTERFACES=%s STALE_DAYS=%d BROAD_PREFIX_MAX=%d" % (
             ",".join(map(str, settings["admin_ports"])), ",".join(sorted(settings["wan"])),
             settings["stale_days"], settings["broad"]),
         "", "SUMMARY", "-------"]
    for sev in ("HIGH", "MEDIUM", "LOW"):
        L.append("%-6s %d" % (sev, sum(1 for f in findings if f["severity"] == sev)))
    for c in sorted(TITLES):
        L.append("%s %-24s %d" % (c, TITLES[c], sum(1 for f in findings if f["check"] == c)))
    L += ["", "FINDINGS", "--------"]
    ordered = sorted(findings, key=lambda f: (SEV_ORDER[f["severity"]], f["check"]))
    if not ordered:
        L.append("No findings.")
    for f in ordered:
        L += ["[%s] %s %s" % (f["severity"], f["check"], TITLES[f["check"]]),
              "  Item:   %s" % f["item"], "  Reason: %s" % f["reason"], ""]
    L += ["", "SKIPPED", "-------"] + (skipped or ["Nothing skipped."])
    L += ["", "CAVEATS", "-------",
          "- Findings are hints for review, not proof of a weakness.",
          "- Only filter rules, aliases, interfaces and NAT port forwards are audited.",
          "- VPN, packages and certificates are not audited.",
          "- Password hashes, private keys and pre-shared keys are never written to this report.",
          "- Rule age is not checked unless the config has a rule timestamp and STALE_DAYS > 0.",
          ""]
    return ascii_safe("\n".join(L))


def main(argv=None):
    ap = argparse.ArgumentParser(description="Offline audit of a pfSense config.xml export.")
    ap.add_argument("config_xml")
    ap.add_argument("--config", metavar="FILE")
    ap.add_argument("--output", metavar="FILE")
    ap.add_argument("--version", action="version", version=VERSION)
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2
    try:
        settings = load_settings(args.config)
        try:
            with open(args.config_xml, "rb") as fh:
                data = fh.read(MAX_BYTES + 1)
        except OSError as exc:
            raise InputError("cannot read %s: %s" % (args.config_xml, exc.strerror))
        if len(data) > MAX_BYTES:
            raise InputError("input file is larger than %d bytes" % MAX_BYTES)
        if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
            raise InputError("XML with DOCTYPE or ENTITY declarations is refused")
        try:
            parser = ET.XMLParser()
            parser.feed(data)
            root = parser.close()
        except ET.ParseError as exc:
            raise InputError("cannot parse XML: %s" % exc)
        if root.tag != "pfsense":
            raise InputError("root element is <%s>, not <pfsense>" % root.tag)
        aud = Auditor(root, settings).run()
        skipped = list(aud.skipped)
        if root.find("filter") is None:
            skipped.append("filter: no <filter> section found")
        report = build_report(args.config_xml, hashlib.sha256(data).hexdigest(),
                              text(root, "version", "unknown"), aud.findings, skipped, settings)
        if args.output:
            try:
                fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="ascii") as fh:
                    fh.write(report)
            except OSError as exc:
                raise InputError("cannot write %s: %s" % (args.output, exc.strerror))
        else:
            sys.stdout.write(report)
    except InputError as exc:
        sys.stderr.write("error: %s\n" % ascii_safe(str(exc)))
        return 2
    return 1 if any(f["severity"] == "HIGH" for f in aud.findings) else 0


if __name__ == "__main__":
    sys.exit(main())
