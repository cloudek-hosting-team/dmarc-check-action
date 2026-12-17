#!/usr/bin/env python3
"""email-auth-check: check a domain's email authentication records from public DNS.

Checks SPF (including the 10-lookup limit), DMARC, DKIM (for the selectors you
give), MX, MTA-STS, TLS-RPT and BIMI. Read-only: it only sends DNS queries and,
for MTA-STS, one HTTPS GET for the published policy file.

Zero dependencies: Python 3.8+ standard library only.

MIT licence. https://github.com/cloudek-hosting-team/email-auth-check
Browser version: https://www.cloudekhosting.com/tools/email-health-check.html
"""
from __future__ import annotations

import argparse
import json
import random
import re
import socket
import struct
import sys
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Tuple

__version__ = "0.1.0"

TYPE_A, TYPE_CNAME, TYPE_MX, TYPE_TXT, TYPE_AAAA = 1, 5, 15, 16, 28
RCODE_NOERROR, RCODE_NXDOMAIN = 0, 3
DEFAULT_SELECTORS = ["selector1", "selector2", "google", "default", "k1", "s1", "s2"]
SPF_LOOKUP_LIMIT = 10
DMARC_STRENGTH = {"none": 0, "quarantine": 1, "reject": 2}


class DnsError(Exception):
    """A DNS query could not be answered (timeout, SERVFAIL, bad reply)."""


# --------------------------------------------------------------------------- #
# Minimal DNS client (RFC 1035 wire format, UDP with TCP fallback)
# --------------------------------------------------------------------------- #

def encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("idna") if label else b""
        if not raw or len(raw) > 63:
            raise ValueError(f"invalid DNS name: {name!r}")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_query(name: str, qtype: int, qid: int) -> bytes:
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)  # RD set
    return header + encode_name(name) + struct.pack(">HH", qtype, 1)


def read_name(msg: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    jumped = False
    end = offset
    hops = 0
    while True:
        if offset >= len(msg):
            raise DnsError("truncated name")
        length = msg[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(msg):
                raise DnsError("truncated pointer")
            pointer = ((length & 0x3F) << 8) | msg[offset + 1]
            if not jumped:
                end = offset + 2
            jumped = True
            offset = pointer
            hops += 1
            if hops > 32:
                raise DnsError("name compression loop")
            continue
        if length == 0:
            if not jumped:
                end = offset + 1
            break
        offset += 1
        labels.append(msg[offset:offset + length].decode("ascii", "replace"))
        offset += length
    return ".".join(labels), end


def parse_txt(rdata: bytes) -> str:
    parts, i = [], 0
    while i < len(rdata):
        n = rdata[i]
        parts.append(rdata[i + 1:i + 1 + n].decode("utf-8", "replace"))
        i += 1 + n
    return "".join(parts)


@dataclass
class DnsAnswer:
    rcode: int
    records: List[object]


def parse_response(msg: bytes, qid: int, qtype: int) -> Tuple[DnsAnswer, bool]:
    """Return (answer, truncated)."""
    if len(msg) < 12:
        raise DnsError("short reply")
    rid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    if rid != qid:
        raise DnsError("reply id mismatch")
    truncated = bool(flags & 0x0200)
    rcode = flags & 0x000F
    offset = 12
    for _ in range(qd):
        _, offset = read_name(msg, offset)
        offset += 4
    records: List[object] = []
    for _ in range(an):
        _, offset = read_name(msg, offset)
        rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", msg[offset:offset + 10])
        offset += 10
        rdata = msg[offset:offset + rdlen]
        if rtype == qtype:
            if rtype == TYPE_TXT:
                records.append(parse_txt(rdata))
            elif rtype == TYPE_MX:
                pref = struct.unpack(">H", rdata[:2])[0]
                host, _ = read_name(msg, offset + 2)
                records.append((pref, host))
            elif rtype == TYPE_CNAME:
                records.append(read_name(msg, offset)[0])
            elif rtype == TYPE_A and rdlen == 4:
                records.append(socket.inet_ntop(socket.AF_INET, rdata))
            elif rtype == TYPE_AAAA and rdlen == 16:
                records.append(socket.inet_ntop(socket.AF_INET6, rdata))
        offset += rdlen
    return DnsAnswer(rcode, records), truncated


def system_resolver() -> str:
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as fh:
            for line in fh:
                m = re.match(r"\s*nameserver\s+(\S+)", line)
                if m:
                    return m.group(1)
    except OSError:
        pass
    return "1.1.1.1"


class Resolver:
    def __init__(self, server: Optional[str] = None, timeout: float = 4.0, tries: int = 2):
        self.server = server or system_resolver()
        self.timeout = timeout
        self.tries = tries
        self.cache: Dict[Tuple[str, int], DnsAnswer] = {}
        self.queries = 0

    def _family(self) -> int:
        return socket.AF_INET6 if ":" in self.server else socket.AF_INET

    def _udp(self, packet: bytes) -> bytes:
        with socket.socket(self._family(), socket.SOCK_DGRAM) as s:
            s.settimeout(self.timeout)
            s.sendto(packet, (self.server, 53))
            data, _ = s.recvfrom(65535)
            return data

    def _tcp(self, packet: bytes) -> bytes:
        with socket.create_connection((self.server, 53), timeout=self.timeout) as s:
            s.sendall(struct.pack(">H", len(packet)) + packet)
            head = self._recv_exact(s, 2)
            return self._recv_exact(s, struct.unpack(">H", head)[0])

    @staticmethod
    def _recv_exact(s: socket.socket, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = s.recv(n - len(buf))
            if not chunk:
                raise DnsError("connection closed")
            buf += chunk
        return buf

    def query(self, name: str, qtype: int) -> DnsAnswer:
        key = (name.lower().rstrip("."), qtype)
        if key in self.cache:
            return self.cache[key]
        last_error: Optional[Exception] = None
        for _ in range(self.tries):
            qid = random.randint(0, 0xFFFF)
            packet = build_query(name, qtype, qid)
            try:
                self.queries += 1
                answer, truncated = parse_response(self._udp(packet), qid, qtype)
                if truncated:
                    answer, _ = parse_response(self._tcp(packet), qid, qtype)
                if answer.rcode not in (RCODE_NOERROR, RCODE_NXDOMAIN):
                    raise DnsError(f"DNS server returned rcode {answer.rcode} for {name}")
                self.cache[key] = answer
                return answer
            except (OSError, DnsError) as exc:
                last_error = exc
        raise DnsError(f"no answer for {name} ({last_error})")

    def txt(self, name: str) -> List[str]:
        return [r for r in self.query(name, TYPE_TXT).records if isinstance(r, str)]


# --------------------------------------------------------------------------- #
# Record parsers (pure functions, unit tested)
# --------------------------------------------------------------------------- #

def parse_tags(record: str) -> Dict[str, str]:
    tags: Dict[str, str] = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


def spf_terms(record: str) -> List[str]:
    return record.split()[1:]


def spf_term_costs_lookup(term: str) -> bool:
    t = term.lstrip("+-~?").lower()
    if t in ("a", "mx", "ptr"):
        return True
    return t.startswith(("include:", "exists:", "redirect=", "a:", "a/", "mx:", "mx/", "ptr:"))


def spf_all_qualifier(record: str) -> Optional[str]:
    for term in spf_terms(record):
        m = re.fullmatch(r"([+\-~?]?)all", term.lower())
        if m:
            return m.group(1) or "+"
    return None


# --------------------------------------------------------------------------- #
# Checks
# --------------------------------------------------------------------------- #

@dataclass
class Finding:
    check: str
    status: str  # pass | warn | fail | info
    summary: str
    records: List[str] = field(default_factory=list)


def count_spf_lookups(resolver: Resolver, domain: str, depth: int = 0, seen: Optional[set] = None) -> Tuple[int, List[str]]:
    """Return (lookups, problems) for the SPF record at domain, following include/redirect."""
    seen = seen if seen is not None else set()
    problems: List[str] = []
    if depth > 10 or domain.lower() in seen:
        return 0, [f"SPF include loop or depth limit at {domain}"]
    seen.add(domain.lower())
    records = [r for r in resolver.txt(domain) if r.lower().startswith("v=spf1")]
    if not records:
        return 0, [f"no SPF record at {domain}"]
    if len(records) > 1:
        problems.append(f"{len(records)} SPF records at {domain} (must be one)")
    total = 0
    for term in spf_terms(records[0]):
        if not spf_term_costs_lookup(term):
            continue
        total += 1
        t = term.lstrip("+-~?")
        target = None
        if t.lower().startswith("include:"):
            target = t.split(":", 1)[1]
        elif t.lower().startswith("redirect="):
            target = t.split("=", 1)[1]
        if target and "%{" not in target:
            n, sub = count_spf_lookups(resolver, target, depth + 1, seen)
            total += n
            problems.extend(sub)
    return total, problems


def check_spf(resolver: Resolver, domain: str) -> Finding:
    records = [r for r in resolver.txt(domain) if r.lower().startswith("v=spf1")]
    if not records:
        return Finding("SPF", "fail", "No SPF record published.")
    if len(records) > 1:
        return Finding("SPF", "fail", f"{len(records)} SPF records found; receivers treat this as an error.", records)
    lookups, problems = count_spf_lookups(resolver, domain)
    qualifier = spf_all_qualifier(records[0])
    notes = []
    status = "pass"
    if lookups > SPF_LOOKUP_LIMIT:
        status = "fail"
        notes.append(f"{lookups} DNS lookups (limit {SPF_LOOKUP_LIMIT}).")
    else:
        notes.append(f"{lookups} of {SPF_LOOKUP_LIMIT} DNS lookups used.")
    if qualifier == "+":
        status = "fail"
        notes.append("Ends in +all, which lets anyone send as this domain.")
    elif qualifier == "?":
        status = "warn" if status == "pass" else status
        notes.append("Ends in ?all (neutral), which gives little protection.")
    elif qualifier is None and "redirect=" not in records[0].lower():
        status = "warn" if status == "pass" else status
        notes.append("No all mechanism.")
    else:
        notes.append(f"Ends in {qualifier}all." if qualifier else "Uses redirect.")
    for p in problems:
        status = "warn" if status == "pass" else status
        notes.append(f"Include problem: {p}.")
    return Finding("SPF", status, " ".join(notes), records)


def check_dmarc(resolver: Resolver, domain: str) -> Finding:
    records = [r for r in resolver.txt(f"_dmarc.{domain}") if r.lower().startswith("v=dmarc1")]
    if not records:
        return Finding("DMARC", "fail", "No DMARC record at _dmarc." + domain + ".")
    if len(records) > 1:
        return Finding("DMARC", "fail", f"{len(records)} DMARC records found; receivers ignore DMARC in this case.", records)
    tags = parse_tags(records[0])
    policy = tags.get("p", "").lower()
    if policy not in DMARC_STRENGTH:
        return Finding("DMARC", "fail", f"Policy tag p is missing or invalid ({policy or 'empty'}).", records)
    notes = [f"Policy p={policy}."]
    status = "pass" if policy in ("quarantine", "reject") else "warn"
    if policy == "none":
        notes.append("p=none only monitors; it does not stop spoofed mail.")
    pct = tags.get("pct")
    if pct and pct != "100":
        status = "warn"
        notes.append(f"pct={pct}: policy applies to only part of the mail.")
    if "rua" not in tags:
        status = "warn" if status == "pass" else status
        notes.append("No rua address, so you get no aggregate reports.")
    return Finding("DMARC", status, " ".join(notes), records)


def check_dkim(resolver: Resolver, domain: str, selectors: List[str]) -> Finding:
    found = []
    for sel in selectors:
        name = f"{sel}._domainkey.{domain}"
        try:
            recs = resolver.txt(name)
        except DnsError:
            continue
        for r in recs:
            if "p=" in r.replace(" ", "").lower() or r.lower().startswith("v=dkim1"):
                key = parse_tags(r).get("p", "")
                found.append(f"{sel}: {'revoked (empty p=)' if key == '' else 'key published'}")
                break
    if not found:
        return Finding("DKIM", "warn",
                       f"No DKIM key found for the selectors tried ({', '.join(selectors)}). "
                       "DKIM selectors cannot be listed from DNS; pass your selector with --selector.")
    live = [f for f in found if f.endswith("key published")]
    status = "pass" if live else "warn"
    return Finding("DKIM", status, "Selectors found: " + "; ".join(found) + ".", found)


def check_mx(resolver: Resolver, domain: str) -> Finding:
    answer = resolver.query(domain, TYPE_MX)
    if answer.rcode == RCODE_NXDOMAIN:
        return Finding("MX", "fail", "Domain does not exist (NXDOMAIN).")
    mx = sorted(r for r in answer.records if isinstance(r, tuple))
    if not mx:
        return Finding("MX", "info", "No MX records; this domain does not receive mail (or uses the A record fallback).")
    if len(mx) == 1 and mx[0][1] in ("", "."):
        return Finding("MX", "info", "Null MX: the domain states it accepts no mail.", ["0 ."])
    return Finding("MX", "pass", f"{len(mx)} MX record(s).", [f"{p} {h}" for p, h in mx])


def fetch_mta_sts_policy(domain: str, timeout: float = 6.0) -> Dict[str, str]:
    url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
    req = urllib.request.Request(url, headers={"User-Agent": f"email-auth-check/{__version__}"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec: fixed https URL
        body = resp.read(65536).decode("utf-8", "replace")
    policy: Dict[str, str] = {}
    for line in body.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            policy.setdefault(k.strip().lower(), v.strip())
    return policy


def check_mta_sts(resolver: Resolver, domain: str, fetch: bool = True) -> Finding:
    records = [r for r in resolver.txt(f"_mta-sts.{domain}") if r.lower().startswith("v=stsv1")]
    if not records:
        return Finding("MTA-STS", "info", "Not published (optional; enforces TLS for inbound mail).")
    if not fetch:
        return Finding("MTA-STS", "pass", "TXT record published (policy file not fetched).", records)
    try:
        policy = fetch_mta_sts_policy(domain)
    except Exception as exc:  # network errors vary by platform
        return Finding("MTA-STS", "warn", f"TXT record found but the policy file could not be fetched ({exc.__class__.__name__}).", records)
    mode = policy.get("mode", "missing")
    status = "pass" if mode == "enforce" else "warn"
    return Finding("MTA-STS", status, f"Policy mode {mode}.", records + [f"mode: {mode}"])


def check_tls_rpt(resolver: Resolver, domain: str) -> Finding:
    records = [r for r in resolver.txt(f"_smtp._tls.{domain}") if r.lower().startswith("v=tlsrptv1")]
    if not records:
        return Finding("TLS-RPT", "info", "Not published (optional; reports TLS delivery failures).")
    return Finding("TLS-RPT", "pass", "Published.", records)


def check_bimi(resolver: Resolver, domain: str) -> Finding:
    records = [r for r in resolver.txt(f"default._bimi.{domain}") if r.lower().startswith("v=bimi1")]
    if not records:
        return Finding("BIMI", "info", "Not published (optional; shows a logo in some mail apps, needs DMARC enforcement).")
    return Finding("BIMI", "pass", "Published.", records)


def run_checks(domain: str, resolver: Resolver, selectors: List[str], fetch_policy: bool = True) -> List[Finding]:
    findings: List[Finding] = []
    for fn in (
        lambda: check_mx(resolver, domain),
        lambda: check_spf(resolver, domain),
        lambda: check_dmarc(resolver, domain),
        lambda: check_dkim(resolver, domain, selectors),
        lambda: check_mta_sts(resolver, domain, fetch_policy),
        lambda: check_tls_rpt(resolver, domain),
        lambda: check_bimi(resolver, domain),
    ):
        try:
            findings.append(fn())
        except DnsError as exc:
            findings.append(Finding("DNS", "warn", str(exc)))
    return findings


def normalise_domain(raw: str) -> str:
    d = raw.strip().lower()
    d = re.sub(r"^[a-z]+://", "", d).split("/")[0].split("@")[-1].rstrip(".")
    if not re.fullmatch(r"(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}", d):
        raise ValueError(f"not a valid domain name: {raw!r}")
    return d


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

ICONS = {"pass": "PASS", "warn": "WARN", "fail": "FAIL", "info": "INFO"}


def render_text(domain: str, findings: List[Finding], show_records: bool) -> str:
    lines = [f"Email authentication for {domain}", ""]
    for f in findings:
        lines.append(f"  [{ICONS[f.status]}] {f.check:<8} {f.summary}")
        if show_records:
            for r in f.records:
                lines.append(f"           {r}")
    counts = {s: sum(1 for f in findings if f.status == s) for s in ICONS}
    lines += ["", f"  {counts['pass']} pass, {counts['warn']} warn, {counts['fail']} fail, {counts['info']} info",
              "  Public DNS at the time of the check. Not proof of delivery or compliance."]
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="emailauth", description="Check SPF, DKIM, DMARC, MX, MTA-STS, TLS-RPT and BIMI from public DNS.")
    p.add_argument("domains", nargs="+", help="domain(s) to check, e.g. example.com")
    p.add_argument("-s", "--selector", action="append", help="DKIM selector to try (repeatable). Default: common selectors")
    p.add_argument("-r", "--resolver", help="DNS server IP (default: first nameserver in /etc/resolv.conf, else 1.1.1.1)")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.add_argument("--records", action="store_true", help="also print the raw records")
    p.add_argument("--no-fetch", action="store_true", help="do not fetch the MTA-STS policy file over HTTPS")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = p.parse_args(argv)

    resolver = Resolver(args.resolver)
    selectors = args.selector or DEFAULT_SELECTORS
    results = []
    worst = 0
    for raw in args.domains:
        try:
            domain = normalise_domain(raw)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        findings = run_checks(domain, resolver, selectors, not args.no_fetch)
        if any(f.status == "fail" for f in findings):
            worst = 1
        results.append({"domain": domain, "findings": [asdict(f) for f in findings]})
        if not args.json:
            print(render_text(domain, findings, args.records))
            print()
    if args.json:
        print(json.dumps({"tool": "email-auth-check", "version": __version__, "resolver": resolver.server, "results": results}, indent=2))
    return worst


if __name__ == "__main__":
    sys.exit(main())
