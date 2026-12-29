#!/usr/bin/env python3
"""Export a completed UTC day of BloodMTA JSONL as RFC 7489 DMARC aggregate XML reports.

Supports gzipped RFC 7489 XML output, optional Mozilla Public Suffix List (`--psl`),
and RFC 7489 section 7.1 external-domain `<policy_domain>._report._dmarc.<target>`
DNS TXT authorization checks.
"""
import argparse
from collections import Counter, defaultdict
from datetime import UTC, date, datetime, timedelta
import gzip
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import secrets
import socket
import struct
import sys
import time
from urllib.parse import unquote
from xml.sax.saxutils import escape


_SIZE_RE = re.compile(r"^([0-9]+)([kmgtKMGT])?$")
_SIZE_MULT = {"k": 1024, "m": 1024**2, "g": 1024**3, "t": 1024**4}
_DMARC1_RE = re.compile(r"^\s*[vV]\s*=\s*DMARC1(?:\s*;|\s*$)")
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$")
_SAFE_FILE_RE = re.compile(r"[^a-z0-9._-]")


def normalize_domain(domain: str) -> str:
    if not isinstance(domain, str):
        return ""
    d = domain.strip().rstrip(".").lower()
    if not d or len(d) > 253 or ".." in d or d.startswith("."):
        return ""
    labels = d.split(".")
    for label in labels:
        if not label or len(label) > 63:
            return ""
        # Allow RFC 1123 hostnames and underscore labels (e.g. `_dmarc`, `_report`).
        if not _LABEL_RE.match(label) and not (label.startswith("_") and len(label) <= 63 and all(c in "abcdefghijklmnopqrstuvwxyz0123456789_-" for c in label)):
            return ""
    return d


def safe_filename_component(raw: str) -> str:
    cleaned = _SAFE_FILE_RE.sub("_", str(raw or "").lower())[:64]
    if not cleaned or cleaned.startswith(".") or ".." in cleaned:
        return "domain"
    return cleaned


class PublicSuffixList:
    """Minimal Mozilla Public Suffix List matcher for RFC 7489 organizational domains."""

    def __init__(self, exact=None, wildcards=None, exceptions=None):
        self.exact = exact or set()
        self.wildcards = wildcards or set()
        self.exceptions = exceptions or set()

    @classmethod
    def from_file(cls, path: Path) -> "PublicSuffixList":
        exact = set()
        wildcards = set()
        exceptions = set()
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("//"):
                continue
            rule = line.split()[0].lower()
            try:
                if rule.startswith("!"):
                    ascii_rule = rule[1:].encode("idna").decode("ascii").rstrip(".")
                    if ascii_rule:
                        exceptions.add(ascii_rule)
                elif rule.startswith("*."):
                    ascii_rule = rule[2:].encode("idna").decode("ascii").rstrip(".")
                    if ascii_rule:
                        wildcards.add(ascii_rule)
                else:
                    ascii_rule = rule.encode("idna").decode("ascii").rstrip(".")
                    if ascii_rule:
                        exact.add(ascii_rule)
            except UnicodeError:
                continue
        return cls(exact=exact, wildcards=wildcards, exceptions=exceptions)

    def org_domain(self, domain: str) -> str:
        d = normalize_domain(domain)
        if not d:
            return ""
        labels = d.split(".")
        if len(labels) <= 1:
            return d
        best_suffix_len = 1  # RFC 7489 default `*` rule when no rule matches.
        for i in range(len(labels)):
            cand = ".".join(labels[i:])
            suffix_len = len(labels) - i
            if cand in self.exceptions:
                best_suffix_len = max(suffix_len - 1, 1)
                break
            if cand in self.exact:
                best_suffix_len = max(best_suffix_len, suffix_len)
                break
            if i + 1 < len(labels):
                parent = ".".join(labels[i + 1:])
                if parent in self.wildcards:
                    best_suffix_len = max(best_suffix_len, suffix_len)
                    break
        if len(labels) <= best_suffix_len:
            return d
        return ".".join(labels[-(best_suffix_len + 1):])


def parse_dmarc_uri(raw: str):
    """Parse an RFC 7489 mailto: URI with optional !size suffix. Returns (email, domain, max_bytes) or None."""
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if len(text) < 10 or not text.lower().startswith("mailto:"):
        return None
    rest = text[7:]
    max_bytes = None
    if "!" in rest:
        addr_part, size_part = rest.split("!", 1)
        m = _SIZE_RE.match(size_part.strip())
        if not m:
            return None
        val = int(m.group(1))
        if val <= 0:
            return None
        mult = _SIZE_MULT.get((m.group(2) or "").lower(), 1)
        max_bytes = val * mult
    else:
        addr_part = rest
    email = unquote(addr_part)
    if "@" not in email or any(ord(c) < 33 or ord(c) == 127 for c in email):
        return None
    local, dom = email.rsplit("@", 1)
    dom = normalize_domain(dom)
    if not local or not dom or "." not in dom:
        return None
    return (f"{local}@{dom}", dom, max_bytes)


def _encode_qname(name: str) -> bytes | None:
    norm = normalize_domain(name)
    if not norm:
        return None
    out = bytearray()
    for label in norm.split("."):
        try:
            b = label.encode("ascii")
        except UnicodeEncodeError:
            return None
        if not b or len(b) > 63:
            return None
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def _read_name(buf: bytes, off: int) -> tuple[str, int] | None:
    labels = []
    cur = off
    end_off = None
    jumps = 0
    while cur < len(buf):
        length = buf[cur]
        if length == 0:
            if end_off is None:
                end_off = cur + 1
            return (".".join(labels).lower(), end_off)
        if (length & 0xC0) == 0xC0:
            if cur + 1 >= len(buf):
                return None
            ptr = ((length & 0x3F) << 8) | buf[cur + 1]
            if ptr >= len(buf) or jumps > 16:
                return None
            if end_off is None:
                end_off = cur + 2
            cur = ptr
            jumps += 1
            continue
        if (length & 0xC0) != 0 or cur + 1 + length > len(buf):
            return None
        labels.append(buf[cur + 1:cur + 1 + length].decode("ascii", errors="replace"))
        cur += 1 + length
    return None


def parse_dns_server(spec: str) -> tuple[str, int]:
    s = spec.strip()
    if s.startswith("["):
        end = s.find("]")
        if end < 0:
            raise ValueError(f"invalid DNS server: {spec!r}")
        host = s[1:end]
        rest = s[end + 1:]
        if not rest:
            return (host, 53)
        if not rest.startswith(":"):
            raise ValueError(f"invalid DNS server: {spec!r}")
        return (host, int(rest[1:]))
    # Bare IPv6 address (multiple colons without brackets).
    try:
        ipaddress.IPv6Address(s)
        return (s, 53)
    except ValueError:
        pass
    host, sep, port_s = s.rpartition(":")
    if sep and host:
        return (host, int(port_s))
    return (s, 53)


def query_txt_dns(qname: str, server: str, port: int = 53, timeout: float = 2.0):
    """Minimal RFC 1035 UDP TXT query for `_report._dmarc.<target>` verification."""
    norm_q = normalize_domain(qname)
    encoded = _encode_qname(norm_q)
    if not norm_q or encoded is None:
        return []
    txid = secrets.randbits(16)
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    question = encoded + struct.pack("!HH", 16, 1)
    infos = socket.getaddrinfo(server, port, type=socket.SOCK_DGRAM)
    if not infos:
        return []
    af, socktype, proto, _, target_addr = infos[0]
    expected_ip = ipaddress.ip_address(target_addr[0])
    expected_port = target_addr[1]
    deadline = time.monotonic() + timeout
    with socket.socket(af, socktype, proto) as sock:
        sock.settimeout(timeout)
        sock.sendto(header + question, target_addr)
        resp = b""
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return []
            sock.settimeout(rem)
            pkt, src = sock.recvfrom(4096)
            try:
                src_ip = ipaddress.ip_address(src[0])
            except ValueError:
                continue
            if src_ip != expected_ip or src[1] != expected_port:
                continue
            if len(pkt) < 12:
                continue
            r_id, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", pkt[:12])
            if r_id != txid:
                continue
            if (flags & 0x8000) == 0 or (flags & 0x0F) != 0:
                return []
            resp = pkt
            break
    off = 12
    for _ in range(qdcount):
        parsed = _read_name(resp, off)
        if parsed is None:
            return []
        _, off = parsed
        off += 4
        if off > len(resp):
            return []
    texts = []
    for _ in range(ancount):
        if off >= len(resp):
            break
        parsed = _read_name(resp, off)
        if parsed is None:
            break
        rr_name, off = parsed
        if off + 10 > len(resp):
            break
        rtype, rclass, _ttl, rdlen = struct.unpack("!HHIH", resp[off:off + 10])
        off += 10
        if off + rdlen > len(resp):
            break
        rdata = resp[off:off + rdlen]
        off += rdlen
        if rtype == 16 and rclass == 1 and rr_name == norm_q:
            chunks = []
            pos = 0
            while pos < len(rdata):
                clen = rdata[pos]
                pos += 1
                if pos + clen > len(rdata):
                    break
                chunks.append(rdata[pos:pos + clen])
                pos += clen
            texts.append(b"".join(chunks).decode("utf-8", errors="replace"))
    return texts


def is_authorized_rua(
    policy_domain: str,
    target_domain: str,
    txt_lookup=None,
    psl: PublicSuffixList | None = None,
) -> bool:
    """RFC 7489 section 7.1 external-domain report authorization check.

    When `psl` is provided, domains sharing the same PSL organizational domain are
    authorized directly. Without a PSL, only exact domain equality (`pol == dst`)
    skips DNS verification so multi-label public suffixes (e.g. `com.mx`, `github.io`)
    can never bypass `_report._dmarc` authorization.
    """
    pol = normalize_domain(policy_domain)
    dst = normalize_domain(target_domain)
    if not pol or not dst:
        return False
    if pol == dst:
        return True
    if psl is not None and psl.org_domain(pol) == psl.org_domain(dst):
        return True
    if txt_lookup is None:
        return False
    qname = f"{pol}._report._dmarc.{dst}"
    try:
        records = txt_lookup(qname) or []
    except (OSError, ValueError):
        return False
    return any(isinstance(rec, str) and _DMARC1_RE.match(rec) for rec in records)


def _xml_clean(text: str) -> str:
    return escape("".join(ch for ch in str(text) if ord(ch) >= 32 and ord(ch) != 127 or ch in "\t\n"))


def render_xml(meta: dict, policy: dict, rows: list) -> str:
    lines = [
        '<?xml version="1.0" encoding="UTF-8" ?>',
        "<feedback>",
        "  <report_metadata>",
        f"    <org_name>{_xml_clean(meta['org_name'])}</org_name>",
        f"    <email>{_xml_clean(meta['email'])}</email>",
    ]
    if meta.get("extra_contact_info"):
        lines.append(f"    <extra_contact_info>{_xml_clean(meta['extra_contact_info'])}</extra_contact_info>")
    lines.extend([
        f"    <report_id>{_xml_clean(meta['report_id'])}</report_id>",
        "    <date_range>",
        f"      <begin>{int(meta['begin'])}</begin>",
        f"      <end>{int(meta['end'])}</end>",
        "    </date_range>",
        "  </report_metadata>",
        "  <policy_published>",
        f"    <domain>{_xml_clean(policy['domain'])}</domain>",
        f"    <adkim>{_xml_clean(policy.get('adkim', 'r'))}</adkim>",
        f"    <aspf>{_xml_clean(policy.get('aspf', 'r'))}</aspf>",
        f"    <p>{_xml_clean(policy.get('p', 'none'))}</p>",
        f"    <sp>{_xml_clean(policy.get('sp') or policy.get('p', 'none'))}</sp>",
        f"    <pct>{int(policy.get('pct', 100))}</pct>",
        "  </policy_published>",
    ])
    for row in rows:
        eff_dis = "none" if row.get("arc_override") else row["disposition"]
        lines.extend([
            "  <record>",
            "    <row>",
            f"      <source_ip>{_xml_clean(row['source_ip'])}</source_ip>",
            f"      <count>{int(row['count'])}</count>",
            "      <policy_evaluated>",
            f"        <disposition>{_xml_clean(eff_dis)}</disposition>",
            f"        <dkim>{'pass' if row['dkim_aligned'] else 'fail'}</dkim>",
            f"        <spf>{'pass' if row['spf_aligned'] else 'fail'}</spf>",
        ])
        if row.get("arc_override"):
            lines.extend([
                "        <reason>",
                "          <type>local_policy</type>",
                "          <comment>arc=pass</comment>",
                "        </reason>",
            ])
        lines.extend([
            "      </policy_evaluated>",
            "    </row>",
            "    <identifiers>",
            f"      <header_from>{_xml_clean(row['header_from'])}</header_from>",
        ])
        if row.get("envelope_from"):
            lines.append(f"      <envelope_from>{_xml_clean(row['envelope_from'])}</envelope_from>")
        lines.extend([
            "    </identifiers>",
            "    <auth_results>",
        ])
        if row.get("dkim_domain"):
            lines.extend([
                "      <dkim>",
                f"        <domain>{_xml_clean(row['dkim_domain'])}</domain>",
            ])
            if row.get("dkim_selector"):
                lines.append(f"        <selector>{_xml_clean(row['dkim_selector'])}</selector>")
            lines.extend([
                f"        <result>{_xml_clean(row['dkim_result'])}</result>",
                "      </dkim>",
            ])
        lines.extend([
            "      <spf>",
            f"        <domain>{_xml_clean(row['spf_domain'] or row['header_from'])}</domain>",
            f"        <result>{_xml_clean(row['spf_result'])}</result>",
            "      </spf>",
            "    </auth_results>",
            "  </record>",
        ])
    lines.append("</feedback>\n")
    return "\n".join(lines)


def _str_field(event: dict, key: str, default: str = "") -> str:
    val = event.get(key)
    if val is None:
        return default
    return str(val)


def reports(
    lines,
    day: date,
    organization: str,
    contact: str,
    extra_contact: str = "",
    txt_lookup=None,
    psl: PublicSuffixList | None = None,
):
    """Aggregate BloodMTA `dmarc_aggregate_record` JSONL lines for UTC `day` into RFC 7489 XML reports."""
    start = datetime(day.year, day.month, day.day, tzinfo=UTC)
    begin_s = int(start.timestamp())
    end_s = begin_s + 86400
    first_ms = begin_s * 1000
    last_ms = end_s * 1000

    counts = Counter()
    policy_meta = {}
    rua_map = defaultdict(set)

    for line in lines:
        if not isinstance(line, str) or not line.startswith("{"):
            continue
        try:
            event = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            continue
        if not isinstance(event, dict) or event.get("event") != "dmarc_aggregate_record":
            continue
        raw_ms = event.get("ms")
        if not isinstance(raw_ms, (int, float)) or isinstance(raw_ms, bool):
            continue
        ms = int(raw_ms)
        if not (first_ms <= ms < last_ms):
            continue
        pol_domain = normalize_domain(_str_field(event, "policy_domain") or _str_field(event, "dmarc_from"))
        if not pol_domain:
            continue

        # Collect authorized rua recipients: prefer pre-authorized list if present, else verify via RFC 7489 7.1.
        auth_uris = event.get("authorized_rua")
        if auth_uris is None:
            auth_uris = []
            raw_list = event.get("rua")
            if isinstance(raw_list, list):
                for raw_uri in raw_list:
                    parsed = parse_dmarc_uri(raw_uri)
                    if parsed and is_authorized_rua(pol_domain, parsed[1], txt_lookup=txt_lookup, psl=psl):
                        auth_uris.append(parsed[0])
        elif isinstance(auth_uris, list):
            verified = []
            for item in auth_uris:
                if not isinstance(item, str):
                    continue
                parsed = parse_dmarc_uri(item if item.lower().startswith("mailto:") else f"mailto:{item}")
                if parsed and (txt_lookup is None or is_authorized_rua(pol_domain, parsed[1], txt_lookup=txt_lookup, psl=psl)):
                    verified.append(parsed[0])
            auth_uris = verified
        else:
            auth_uris = []

        if not auth_uris:
            continue
        for u in auth_uris:
            rua_map[pol_domain].add(u)

        try:
            pct = int(event.get("pct", 100))
        except (TypeError, ValueError):
            pct = 100
        try:
            cnt = int(event.get("count", 1))
        except (TypeError, ValueError):
            cnt = 1
        if cnt <= 0:
            continue

        policy_meta.setdefault(pol_domain, {
            "domain": pol_domain,
            "adkim": _str_field(event, "adkim", "r") or "r",
            "aspf": _str_field(event, "aspf", "r") or "r",
            "p": _str_field(event, "policy", "none") or "none",
            "sp": _str_field(event, "subdomain_policy") or _str_field(event, "policy", "none") or "none",
            "pct": pct,
        })

        arc_ov = bool(event.get("arc_override", False))
        eff_dis = "none" if arc_ov else (_str_field(event, "disposition", "none") or "none")
        key = (
            pol_domain,
            _str_field(event, "source_ip"),
            eff_dis,
            bool(event.get("dkim_aligned", False)),
            bool(event.get("spf_aligned", False)),
            _str_field(event, "header_from", pol_domain) or pol_domain,
            _str_field(event, "envelope_from"),
            _str_field(event, "dkim_domain"),
            _str_field(event, "dkim_selector"),
            _str_field(event, "dkim_result", "none") or "none",
            _str_field(event, "spf_domain"),
            _str_field(event, "spf_result", "none") or "none",
            arc_ov,
        )
        counts[key] += cnt

    by_domain = defaultdict(list)
    for key, count in sorted(counts.items()):
        (pol_domain, source_ip, disposition, dkim_aligned, spf_aligned, header_from,
         envelope_from, dkim_domain, dkim_selector, dkim_result, spf_domain, spf_result, arc_override) = key
        by_domain[pol_domain].append({
            "source_ip": source_ip,
            "count": count,
            "disposition": disposition,
            "dkim_aligned": dkim_aligned,
            "spf_aligned": spf_aligned,
            "header_from": header_from,
            "envelope_from": envelope_from,
            "dkim_domain": dkim_domain,
            "dkim_selector": dkim_selector,
            "dkim_result": dkim_result,
            "spf_domain": spf_domain,
            "spf_result": spf_result,
            "arc_override": arc_override,
        })

    reporter_domain = safe_filename_component(
        normalize_domain(contact.rsplit("@", 1)[-1]) if "@" in contact else "localhost"
    )
    for pol_domain in sorted(by_domain):
        rua_list = sorted(rua_map[pol_domain])
        digest = hashlib.sha256(f"{contact} {day} {pol_domain} {','.join(rua_list)}".encode()).hexdigest()[:32]
        report_id = f"{day}-{digest}"
        meta = {
            "org_name": organization,
            "email": contact,
            "extra_contact_info": extra_contact,
            "report_id": report_id,
            "begin": begin_s,
            "end": end_s,
        }
        xml_text = render_xml(meta, policy_meta[pol_domain], by_domain[pol_domain])
        safe_pol = safe_filename_component(pol_domain)
        filename = f"{reporter_domain}!{safe_pol}!{begin_s}!{end_s}.xml.gz"
        yield {
            "policy_domain": pol_domain,
            "rua": rua_list,
            "report_id": report_id,
            "filename": filename,
            "xml": xml_text,
            "gzip_bytes": gzip.compress(xml_text.encode("utf-8"), mtime=0),
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--date", type=date.fromisoformat, default=datetime.now(UTC).date() - timedelta(days=1))
    parser.add_argument("--organization", required=True)
    parser.add_argument("--contact", required=True)
    parser.add_argument("--extra-contact", default="")
    parser.add_argument("--output-dir", type=Path, default=None, help="Write RFC 7489 .xml.gz files into this directory")
    parser.add_argument("--dns-server", default="", help="Optional IPv4/IPv6 DNS server[:port] for RFC 7489 7.1 external rua check")
    parser.add_argument("--psl", type=Path, default=None, help="Optional Mozilla Public Suffix List file for org-domain matching")
    args = parser.parse_args()

    txt_lookup = None
    if args.dns_server:
        host, port = parse_dns_server(args.dns_server)
        txt_lookup = lambda qname: query_txt_dns(qname, host, port=port)

    psl = PublicSuffixList.from_file(args.psl) if args.psl else None

    out_dir_resolved = None
    if args.output_dir:
        args.output_dir.mkdir(parents=True, exist_ok=True)
        out_dir_resolved = args.output_dir.resolve()

    for item in reports(sys.stdin, args.date, args.organization, args.contact, args.extra_contact, txt_lookup=txt_lookup, psl=psl):
        out = {
            "policy_domain": item["policy_domain"],
            "rua": item["rua"],
            "report_id": item["report_id"],
            "filename": item["filename"],
        }
        if args.output_dir and out_dir_resolved is not None:
            target = (args.output_dir / item["filename"]).resolve()
            if not target.is_relative_to(out_dir_resolved):
                raise ValueError(f"refusing to write outside output directory: {item['filename']}")
            target.write_bytes(item["gzip_bytes"])
            out["path"] = str(target)
        else:
            out["xml"] = item["xml"]
        print(json.dumps(out, separators=(",", ":")))


if __name__ == "__main__":
    main()
