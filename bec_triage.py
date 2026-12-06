#!/usr/bin/env python3
"""
bec-triage: offline triage of Microsoft 365 business email compromise (BEC).

Reads exports you already have:
  * Unified Audit Log (Purview "Audit" search CSV, Search-UnifiedAuditLog CSV,
    or JSON / JSONL from tools such as Microsoft-Extractor-Suite)
  * Entra ID sign-in logs (portal CSV or JSON download, Graph JSON; interactive
    and non-interactive)

It looks for BEC indicators, correlates mailbox and directory activity with
suspicious sign-ins, scores each account, and writes a self-contained HTML
report plus JSON/CSV exports. Standard library only; no network access.

Findings are leads for an analyst, not conclusions.

Usage:
  python3 bec_triage.py <files or folders...> -o <output folder> [options]
  python3 bec_triage.py --help
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import math
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

__version__ = "0.1.0"
TOOL = "bec-triage"

try:
    csv.field_size_limit(sys.maxsize)
except OverflowError:  # pragma: no cover - 32-bit platforms
    csv.field_size_limit(2 ** 31 - 1)

UTC = dt.timezone.utc

# --------------------------------------------------------------------------
# Tunables and reference data. Everything here can be overridden from the CLI
# or by editing this block; the README lists what each one does.
# --------------------------------------------------------------------------
DEFAULTS = {
    "home_countries": ["US"],
    "tenant_domains": [],
    "window_hours": 24,          # how long after a suspicious sign-in to correlate activity
    "spray_min_users": 5,        # distinct accounts failing from one IP ...
    "spray_window_min": 60,      # ... inside this many minutes
    "brute_min_failures": 10,
    "brute_window_min": 30,
    "fatigue_min_denials": 3,
    "fatigue_window_min": 60,
    "mass_delete_items": 25,
    "mass_delete_window_min": 60,
    "rare_country_share": 0.3,   # share of a user's active days below which a country is "rare"
    "travel_kmh": 900,
    "travel_min_km": 500,
    "country_hop_hours": 2,      # used when no coordinates are available
    "known_ip_days": 3,
}

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEV_POINTS = {"info": 0, "low": 5, "medium": 12, "high": 25, "critical": 40}

RULES = {
    # sign-in log rules
    "SI-RISK":          ("Entra ID risk detection on a successful sign-in", "signin", "T1078.004"),
    "SI-SESSION":       ("Session reused from another country (token replay / AiTM)", "signin", "T1550.004, T1557"),
    "SI-TRAVEL":        ("Impossible travel between successful sign-ins", "signin", "T1078.004"),
    "SI-RARE-COUNTRY":  ("Successful sign-in from a country unusual for the account", "signin", "T1078.004"),
    "SI-HOSTING":       ("Successful sign-in from a hosting / VPS network", "signin", "T1078.004"),
    "SI-UNUSUAL-UA":    ("Successful sign-in with a scripted or obsolete user agent", "signin", "T1078.004"),
    "SI-LEGACY":        ("Legacy authentication succeeded", "signin", "T1078.004"),
    "SI-SPRAY":         ("Password spray from one source IP", "signin", "T1110.003"),
    "SI-BRUTE":         ("Repeated password failures against one account", "signin", "T1110.001"),
    "SI-SPRAY-SUCCESS": ("Successful sign-in from a spraying / brute-forcing IP", "signin", "T1110"),
    "SI-MFA-FATIGUE":   ("Burst of denied MFA prompts (password already known)", "signin", "T1621"),
    "SI-IOC":           ("Sign-in from an analyst-supplied IOC address", "signin", ""),
    # audit log rules
    "MBX-INBOX-RULE":   ("Suspicious inbox rule", "ual", "T1564.008, T1114.003"),
    "MBX-RULE-REMOVED": ("Inbox rule removed or disabled", "ual", ""),
    "MBX-FORWARDING":   ("Mailbox-level forwarding set", "ual", "T1114.003"),
    "MBX-DELEGATION":   ("Mailbox or folder permission granted", "ual", "T1098.002"),
    "MBX-TRANSPORT":    ("Transport rule redirecting or copying mail", "ual", "T1114.003"),
    "MBX-SEARCH":       ("Mailbox searches for payment or security terms", "ual", "T1114.002"),
    "MBX-MASS-DELETE":  ("Bulk mail deletion", "ual", "T1070.008"),
    "MBX-FLAGGED-IP":   ("Mailbox and file activity from a flagged IP", "ual", "T1114.002, T1534"),
    "ID-CONSENT":       ("OAuth application consent", "ual", "T1528"),
    "ID-MFA-CHANGE":    ("Authentication method registered or changed", "ual", "T1556.006"),
    "ID-ROLE":          ("Directory role assigned", "ual", "T1098.003"),
    "ID-APP-CREDS":     ("Credentials added to an application", "ual", "T1098.001"),
    "SP-ANON-LINK":     ("Anonymous sharing link created during suspicious activity", "ual", ""),
}

# Hosting / VPS ASNs commonly seen in account-takeover infrastructure. A starter
# list: extend it for your environment with --hosting-asn.
HOSTING_ASNS = {
    14061: "DigitalOcean", 63949: "Akamai (Linode)", 20473: "Vultr (Choopa)", 16276: "OVH",
    24940: "Hetzner", 16509: "Amazon AWS", 14618: "Amazon AWS", 396982: "Google Cloud",
    9009: "M247", 51167: "Contabo", 60781: "Leaseweb", 31898: "Oracle Cloud",
    45102: "Alibaba Cloud", 132203: "Tencent Cloud", 47583: "Hostinger", 212238: "Datacamp",
    36352: "ColoCrossing", 53667: "FranTech (BuyVM)",
}

PW_FAIL_CODES = {50126, 50053, 50034, 50056}
INTERRUPT_CODES = {50074, 50076, 50079, 50140, 50072, 50158, 50097, 50125, 50199, 81010, 81012}
MFA_DENIED_CODES = {500121}

LEGACY_CLIENTS = {
    "exchange activesync", "imap4", "imap", "pop3", "pop", "authenticated smtp", "smtp",
    "other clients", "mapi over http", "offline address book", "outlook anywhere (rpc over http)",
    "exchange web services", "autodiscover", "reporting web services", "exchange online powershell",
}

UNUSUAL_UA = [
    ("python-requests", "Python requests"), ("python-urllib", "Python urllib"), ("aiohttp", "Python aiohttp"),
    ("axios/", "axios"), ("node-fetch", "node-fetch"), ("go-http-client", "Go HTTP client"),
    ("curl/", "curl"), ("wget/", "wget"), ("okhttp", "OkHttp"), ("libwww-perl", "libwww-perl"),
    ("fasthttp", "fasthttp"), ("postmanruntime", "Postman"), ("powershell", "PowerShell"),
    ("msie ", "obsolete Internet Explorer"), ("windows nt 5.", "obsolete Windows (XP era)"),
    ("windows nt 6.0", "obsolete Windows (Vista)"), ("windows nt 6.1", "obsolete Windows 7"),
]

STRONG_HIDE_FOLDERS = {"rss feeds", "rss subscriptions", "rss", "conversation history", "notes", "sync issues",
                       "junk email", "junk e-mail", "deleted items", "outbox", "social activity notifications"}
WEAK_HIDE_FOLDERS = {"archive"}

KEYWORDS = ["invoice", "payment", "wire", "remittance", "bank", "ach", "routing", "account number", "transfer",
            "w-2", "w2", "payroll", "direct deposit", "swift", "iban", "overdue", "statement", "hack", "hacked",
            "phish", "phishing", "compromise", "compromised", "fraud", "suspicious", "spam", "virus", "malware",
            "password", "helpdesk", "help desk", "it support", "security"]
KEYWORD_RE = re.compile(r"(?<![a-z0-9])(" + "|".join(re.escape(k) for k in sorted(KEYWORDS, key=len, reverse=True))
                        + r")(?![a-z0-9])", re.I)

RISKY_SCOPES = {
    "mail.read", "mail.readwrite", "mail.send", "mail.readbasic", "mail.readbasic.all", "mailboxsettings.readwrite",
    "ews.accessasuser.all", "full_access_as_user", "imap.accessasuser.all", "pop.accessasuser.all", "smtp.send",
    "exchange.manage", "files.read.all", "files.readwrite.all", "sites.readwrite.all", "contacts.read",
    "user.readwrite.all", "directory.readwrite.all", "mail.read.shared", "mail.readwrite.shared", "mail.send.shared",
}
# Apps repeatedly reported in BEC intrusions. A starter list; verify against
# your own threat intel and extend with --abused-app.
ABUSED_APPS = ["perfectdata software", "em client", "newsletter software supermailer", "sigparser", "rclone"]

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+'\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")

# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------


def sev_rank(s):
    return SEVERITIES.index(s)


def bump(s, n=1):
    return SEVERITIES[max(0, min(len(SEVERITIES) - 1, sev_rank(s) + n))]


_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(\.\d+)?\s*(Z|[+-]\d{2}:?\d{2})?$", re.I)
_TS_FORMATS = ["%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S", "%m/%d/%Y, %I:%M:%S %p", "%m/%d/%Y %H:%M",
               "%d/%m/%Y %H:%M:%S"]


def parse_ts(v):
    """Parse the timestamp shapes M365 exports use. Naive values are treated as UTC."""
    if v is None or v == "":
        return None
    if isinstance(v, dt.datetime):
        return v if v.tzinfo else v.replace(tzinfo=UTC)
    s = str(v).strip()
    m = _TS_RE.match(s)
    if m:
        base = dt.datetime.strptime(m.group(1) + "T" + m.group(2), "%Y-%m-%dT%H:%M:%S")
        if m.group(3):
            base = base.replace(microsecond=int((m.group(3)[1:] + "000000")[:6]))
        tz = m.group(4)
        if tz and tz.upper() != "Z":
            sign = 1 if tz[0] == "+" else -1
            digits = tz[1:].replace(":", "")
            base -= sign * dt.timedelta(hours=int(digits[:2]), minutes=int(digits[2:4] or 0))
        return base.replace(tzinfo=UTC)
    if s.startswith("/Date(") and s.endswith(")/"):
        try:
            return dt.datetime.fromtimestamp(int(re.sub(r"[^0-9]", "", s[6:19])) / 1000, UTC)
        except ValueError:
            return None
    for f in _TS_FORMATS:
        try:
            return dt.datetime.strptime(s, f).replace(tzinfo=UTC)
        except ValueError:
            pass
    return None


def iso(ts):
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ") if ts else ""


def human(ts):
    return ts.strftime("%Y-%m-%d %H:%M UTC") if ts else "?"


def norm_ip(v):
    if not v:
        return ""
    s = str(v).strip()
    if s.startswith("["):
        s = s[1:].split("]")[0]
    elif s.count(":") == 1:          # IPv4:port
        s = s.split(":")[0]
    if s.lower().startswith("::ffff:") and "." in s:
        s = s[7:]
    return s.lower()


def cget(d, path, default=None):
    """Case-insensitive dotted lookup into nested dicts."""
    cur = d
    for part in path.split("."):
        if not isinstance(cur, dict):
            return default
        if part in cur:
            cur = cur[part]
            continue
        low = part.lower()
        for k, v in cur.items():
            if str(k).lower() == low:
                cur = v
                break
        else:
            return default
    return default if cur is None else cur


def first(d, *paths):
    for p in paths:
        v = cget(d, p)
        if v not in (None, "", [], {}):
            return v
    return None


def to_int(v):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def truthy(v):
    return str(v).strip().lower() in ("true", "1", "yes", "$true")


def emails(text):
    return [e.strip("'\"").lower() for e in EMAIL_RE.findall(str(text or ""))]


def name_value_map(items):
    """[{'Name':..,'Value':..}] -> {name_lower: value}"""
    out = {}
    if isinstance(items, list):
        for it in items:
            if isinstance(it, dict):
                n = it.get("Name") if "Name" in it else it.get("name")
                if n is not None:
                    v = it.get("Value", it.get("value", it.get("NewValue", it.get("newValue"))))
                    out[str(n).lower()] = "" if v is None else v
    return out


def haversine_km(a_lat, a_lon, b_lat, b_lon):
    r = 6371.0
    p1, p2 = math.radians(a_lat), math.radians(b_lat)
    dp, dl = p2 - p1, math.radians(b_lon - a_lon)
    h = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(h))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def detect_encoding(path):
    with open(path, "rb") as fh:
        head = fh.read(4)
    if head.startswith(b"\xff\xfe") or head.startswith(b"\xfe\xff"):
        return "utf-16"
    return "utf-8-sig"


def norm_header(h):
    return re.sub(r"\s+", " ", (h or "").replace("﻿", "").strip().lower())


def short(v, n=160):
    s = v if isinstance(v, str) else json.dumps(v, default=str)
    return s if len(s) <= n else s[: n - 1] + "…"


# --------------------------------------------------------------------------
# loading
# --------------------------------------------------------------------------


def load_json_records(path, enc):
    text = Path(path).read_text(encoding=enc, errors="replace").strip()
    if not text:
        return [], 0
    if text[0] in "[{":
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                for key in ("value", "records", "Records", "results", "data"):
                    if isinstance(obj.get(key), list):
                        return obj[key], 0
                return [obj], 0
            return list(obj), 0
        except json.JSONDecodeError:
            pass
    recs, errors = [], 0
    for line in text.splitlines():
        line = line.strip().rstrip(",")
        if not line or line in ("[", "]"):
            continue
        try:
            recs.append(json.loads(line))
        except json.JSONDecodeError:
            errors += 1
    return recs, errors


def classify_record(r):
    if not isinstance(r, dict):
        return None
    keys = {str(k).lower() for k in r}
    if "auditdata" in keys:
        return "ual"
    if "operation" in keys and ("creationtime" in keys or "workload" in keys):
        return "ual"
    if "createddatetime" in keys and ({"userprincipalname", "ipaddress"} & keys):
        return "signin"
    if {"date (utc)", "ip address"} & keys:
        return "signin"
    return None


def interactive_hint(path):
    n = path.name.lower().replace("_", "").replace("-", "").replace(" ", "")
    if "noninteractive" in n:
        return False
    if "interactive" in n:
        return True
    return None


def norm_ual(ad, row=None):
    row = row or {}
    ts = parse_ts(cget(ad, "CreationTime")) or parse_ts(first(row, "CreationDate", "creationdate"))
    op = str(first(ad, "Operation") or first(row, "Operation", "Operations") or "")
    user = str(first(ad, "UserId") or first(row, "UserId", "UserIds") or "").lower()
    ip = norm_ip(first(ad, "ClientIP", "ClientIPAddress", "ActorIpAddress"))
    return {"src": "UAL", "ts": ts, "op": op, "user": user, "ip": ip,
            "workload": str(cget(ad, "Workload", "") or ""), "rt": cget(ad, "RecordType", ""), "data": ad}


def classify_status(code, text=None):
    if text:
        t = str(text).lower()
        if t.startswith("succ"):
            return "success"
        if "interrupt" in t:
            return "interrupted"
        if "fail" in t:
            return "failure"
    if code is None:
        return "unknown"
    if code == 0:
        return "success"
    if code in INTERRUPT_CODES:
        return "interrupted"
    return "failure"


def _auth_details_text(v):
    if isinstance(v, list):
        parts = []
        for d in v:
            if isinstance(d, dict):
                parts.append(" ".join(str(x) for x in (cget(d, "authenticationMethod", ""),
                                                        cget(d, "authenticationStepResultDetail", "")) if x))
        return "; ".join(p for p in parts if p)
    return str(v or "")


def norm_signin_json(r, hint):
    code = to_int(first(r, "status.errorCode", "errorCode", "Status.ErrorCode"))
    risk_events = first(r, "riskEventTypes_v2", "riskEventTypes") or []
    if isinstance(risk_events, str):
        risk_events = [x.strip() for x in re.split(r"[;,]", risk_events) if x.strip()]
    inter = cget(r, "isInteractive")
    if isinstance(inter, str):
        inter = truthy(inter)
    lat = first(r, "location.geoCoordinates.latitude")
    lon = first(r, "location.geoCoordinates.longitude")
    asn = to_int(first(r, "autonomousSystemNumber", "asn"))
    return {
        "src": "SignIn",
        "ts": parse_ts(first(r, "createdDateTime")),
        "user": str(first(r, "userPrincipalName", "signInIdentifier") or "").lower(),
        "display": str(first(r, "userDisplayName") or ""),
        "ip": norm_ip(first(r, "ipAddress")),
        "country": str(first(r, "location.countryOrRegion") or "").upper(),
        "city": str(first(r, "location.city") or ""),
        "state": str(first(r, "location.state") or ""),
        "lat": float(lat) if lat not in (None, "") else None,
        "lon": float(lon) if lon not in (None, "") else None,
        "asn": asn,
        "app": str(first(r, "appDisplayName") or ""),
        "resource": str(first(r, "resourceDisplayName") or ""),
        "client_app": str(first(r, "clientAppUsed") or ""),
        "ua": str(first(r, "userAgent") or ""),
        "code": code,
        "status": classify_status(code),
        "reason": str(first(r, "status.failureReason", "failureReason") or ""),
        "device_id": str(first(r, "deviceDetail.deviceId") or ""),
        "os": str(first(r, "deviceDetail.operatingSystem") or ""),
        "browser": str(first(r, "deviceDetail.browser") or ""),
        "compliant": truthy(first(r, "deviceDetail.isCompliant")),
        "managed": truthy(first(r, "deviceDetail.isManaged")),
        "risk_level": str(first(r, "riskLevelDuringSignIn", "riskLevelAggregated") or "none").lower(),
        "risk_events": [str(x) for x in risk_events if str(x).lower() not in ("none", "")],
        "session": str(first(r, "sessionId", "session id") or ""),
        "correlation": str(first(r, "correlationId") or ""),
        "rid": str(first(r, "id", "requestId") or ""),
        "interactive": inter if isinstance(inter, bool) else hint,
        "auth_detail": _auth_details_text(first(r, "authenticationDetails")),
        "auth_req": str(first(r, "authenticationRequirement") or ""),
        "raw": r,
    }


def norm_signin_csv(row, hint):
    g = lambda *names: next((row[n] for n in names if row.get(n) not in (None, "")), None)  # noqa: E731
    loc = g("location") or ""
    parts = [p.strip() for p in loc.split(",")] if loc else []
    country = (g("country") or (parts[-1] if parts else "") or "").upper()
    city = g("city") or (parts[0] if len(parts) >= 2 else "")
    state = g("state") or (parts[1] if len(parts) >= 3 else "")
    code = to_int(g("sign-in error code", "error code", "errorcode", "status.errorcode"))
    inter = g("is interactive", "isinteractive")
    risk_events = g("risk event types", "risk event types v2", "riskeventtypes_v2") or ""
    lat, lon = g("latitude"), g("longitude")
    return {
        "src": "SignIn",
        "ts": parse_ts(g("date (utc)", "createddatetime", "date", "time")),
        "user": str(g("username", "user principal name", "userprincipalname", "sign-in identifier", "user") or "").lower(),
        "display": str(g("user", "userdisplayname") or ""),
        "ip": norm_ip(g("ip address", "ipaddress", "ip")),
        "country": country if len(country) <= 3 else "",
        "city": city, "state": state,
        "lat": float(lat) if lat else None, "lon": float(lon) if lon else None,
        "asn": to_int(g("autonomous system number", "asn")),
        "app": str(g("application", "appdisplayname") or ""),
        "resource": str(g("resource", "resourcedisplayname") or ""),
        "client_app": str(g("client app", "clientappused") or ""),
        "ua": str(g("user agent", "useragent") or ""),
        "code": code,
        "status": classify_status(code, g("status")),
        "reason": str(g("failure reason", "failurereason") or ""),
        "device_id": str(g("device id", "deviceid") or ""),
        "os": str(g("operating system", "operatingsystem") or ""),
        "browser": str(g("browser") or ""),
        "compliant": truthy(g("compliant", "iscompliant")),
        "managed": truthy(g("managed", "ismanaged")),
        "risk_level": str(g("risk level (during sign-in)", "risk level during sign-in", "risklevelduringsignin") or "none").lower(),
        "risk_events": [x.strip() for x in re.split(r"[;,]", risk_events) if x.strip() and x.strip().lower() != "none"],
        "session": str(g("session id", "sessionid") or ""),
        "correlation": str(g("correlation id", "correlationid") or ""),
        "rid": str(g("request id", "id") or ""),
        "interactive": truthy(inter) if inter is not None else hint,
        "auth_detail": " ".join(str(x) for x in (g("multifactor authentication result"),
                                                 g("multifactor authentication auth method"),
                                                 g("multifactor authentication auth detail")) if x),
        "auth_req": str(g("authentication requirement") or ""),
        "raw": row,
    }


def signin_from_ual_logon(e):
    """UserLoggedIn / UserLoginFailed records, used when no Entra sign-in export is loaded."""
    ad = e["data"]
    ext = name_value_map(cget(ad, "ExtendedProperties", []))
    devp = name_value_map(cget(ad, "DeviceProperties", []))
    code = to_int(cget(ad, "ErrorNumber"))
    ok = e["op"].lower() == "userloggedin"
    if code is None:
        code = 0 if ok else -1
    return {
        "src": "SignIn", "ts": e["ts"], "user": e["user"], "display": "", "ip": e["ip"],
        "country": "", "city": "", "state": "", "lat": None, "lon": None, "asn": None,
        "app": str(cget(ad, "ApplicationId", "") or ""), "resource": "", "client_app": "",
        "ua": str(ext.get("useragent", "")), "code": code,
        "status": "success" if ok else classify_status(code),
        "reason": str(cget(ad, "LogonError", "") or ""), "device_id": str(devp.get("id", "")),
        "os": str(devp.get("os", "")), "browser": str(devp.get("browsertype", "")),
        "compliant": truthy(devp.get("iscompliant")), "managed": truthy(devp.get("ismanaged")),
        "risk_level": "none", "risk_events": [], "session": str(devp.get("sessionid", "")),
        "correlation": "", "rid": str(cget(ad, "Id", "")), "interactive": None,
        "auth_detail": str(ext.get("resultstatusdetail", "")), "auth_req": "", "raw": ad, "from_ual": True,
    }


def load_inputs(paths, warn):
    files = []
    for p in paths:
        p = Path(p)
        if p.is_dir():
            files += sorted(x for x in p.rglob("*") if x.is_file() and x.suffix.lower() in (".csv", ".json", ".jsonl", ".ndjson"))
        elif p.is_file():
            files.append(p)
        else:
            warn(f"Input not found: {p}")
    ual, signins, inputs = [], [], []
    for f in files:
        enc = detect_encoding(f)
        info = {"file": f.name, "path": str(f), "sha256": sha256_file(f), "bytes": f.stat().st_size,
                "kind": "unrecognised", "records": 0, "errors": 0}
        inputs.append(info)
        hint = interactive_hint(f)
        try:
            if f.suffix.lower() == ".csv":
                with open(f, encoding=enc, errors="replace", newline="") as fh:
                    reader = csv.DictReader(fh)
                    headers = [norm_header(h) for h in (reader.fieldnames or [])]
                    if "auditdata" in headers:
                        info["kind"] = "Unified Audit Log (CSV)"
                        key = next(h for h in reader.fieldnames if norm_header(h) == "auditdata")
                        for row in reader:
                            try:
                                ad = json.loads(row.get(key) or "{}")
                            except json.JSONDecodeError:
                                info["errors"] += 1
                                continue
                            ual.append(norm_ual(ad, row))
                            info["records"] += 1
                    elif {"ip address", "date (utc)", "request id", "sign-in error code"} & set(headers) or \
                            ("createddatetime" in headers and "ipaddress" in headers):
                        info["kind"] = "Entra sign-ins (CSV)" + (" non-interactive" if hint is False else
                                                                 " interactive" if hint else "")
                        for row in reader:
                            nrow = {norm_header(k): v for k, v in row.items() if k}
                            signins.append(norm_signin_csv(nrow, hint))
                            info["records"] += 1
                    else:
                        warn(f"{f.name}: CSV header not recognised as a UAL or sign-in export; skipped")
            else:
                recs, errs = load_json_records(f, enc)
                info["errors"] += errs
                kinds = Counter(classify_record(r) for r in recs[:50])
                kinds.pop(None, None)
                kind = kinds.most_common(1)[0][0] if kinds else None
                if kind == "ual":
                    info["kind"] = "Unified Audit Log (JSON)"
                    for r in recs:
                        if not isinstance(r, dict):
                            info["errors"] += 1
                            continue
                        ad = cget(r, "AuditData")
                        if isinstance(ad, str):
                            try:
                                ad = json.loads(ad)
                            except json.JSONDecodeError:
                                info["errors"] += 1
                                continue
                        ual.append(norm_ual(ad if isinstance(ad, dict) else r, r))
                        info["records"] += 1
                elif kind == "signin":
                    info["kind"] = "Entra sign-ins (JSON)" + (" non-interactive" if hint is False else
                                                              " interactive" if hint else "")
                    for r in recs:
                        if isinstance(r, dict):
                            signins.append(norm_signin_json(r, hint))
                            info["records"] += 1
                else:
                    warn(f"{f.name}: JSON content not recognised as a UAL or sign-in export; skipped")
        except (OSError, UnicodeError, csv.Error) as exc:
            warn(f"{f.name}: could not be read ({exc})")
        if info["errors"]:
            warn(f"{f.name}: {info['errors']} record(s) could not be parsed")
    return ual, signins, inputs


# --------------------------------------------------------------------------
# analysis
# --------------------------------------------------------------------------


class Analyzer:
    def __init__(self, ual, signins, cfg, ioc_ips=None, hosting=None, abused_apps=None):
        self.cfg = cfg
        key = lambda e: e["ts"] or dt.datetime.min.replace(tzinfo=UTC)  # noqa: E731
        self.ual = sorted(ual, key=key)
        self.si = sorted(signins, key=key)
        self.ioc = set(ioc_ips or [])
        self.hosting = dict(HOSTING_ASNS, **(hosting or {}))
        self.abused_apps = list(ABUSED_APPS) + [a.lower() for a in (abused_apps or [])]
        self.home = {c.upper() for c in cfg["home_countries"]}
        self.findings = []
        self.flagged = defaultdict(set)
        self.windows = defaultdict(list)
        self.rule_status = {}
        self.notes = []
        self.profile = {}
        self.name_to_upn = {}
        self.tenant_domains = {d.lower() for d in cfg["tenant_domains"]}
        self.spray_ips = {}

    # -- plumbing ---------------------------------------------------------
    def add(self, rule, severity, user, ts, title, summary, ip="", reasons=None, evidence=None,
            raw=None, events=None, window=False):
        f = {
            "id": f"F{len(self.findings) + 1:04d}", "rule": rule, "rule_name": RULES[rule][0],
            "severity": severity, "user": user or "", "ts": ts, "title": title, "summary": summary,
            "ip": ip or "", "reasons": list(reasons or []), "evidence": evidence or {}, "raw": raw,
            "eids": [e["eid"] for e in (events or []) if "eid" in e][:500], "mitre": RULES[rule][2],
        }
        self.findings.append(f)
        for e in events or []:
            e.setdefault("fids", []).append(f["id"])
        if window and user and sev_rank(severity) >= sev_rank("medium"):
            self.windows[user].append((ts, ts + dt.timedelta(hours=self.cfg["window_hours"]), f"suspicious sign-in {f['id']}"))
        return f

    def flag(self, ip, reason):
        if ip:
            self.flagged[ip].add(reason)

    def ran(self, rule, status, note=""):
        self.rule_status[rule] = (status, note)

    def ctx(self, user, ts, ip):
        """Is this audit event tied to a suspicious sign-in by IP or by time?"""
        notes = []
        if ip and ip in self.flagged:
            notes.append(f"client IP {ip} is flagged ({', '.join(sorted(self.flagged[ip]))})")
        cover = [(a, fid) for a, b, fid in self.windows.get(user, []) if ts and a <= ts <= b]
        best = None
        if cover:
            # anchor on the start of the most recent burst of suspicious sign-ins
            latest = max(a for a, _ in cover)
            best = min((x for x in cover if x[0] >= latest - dt.timedelta(hours=2)), key=lambda x: x[0])
        if best:
            hrs = (ts - best[0]).total_seconds() / 3600
            notes.append(f"{hrs:.1f} h after {best[1]}")
        return bool(notes), notes

    def is_external(self, addr):
        dom = addr.rsplit("@", 1)[-1].lower()
        return not any(dom == d or dom.endswith("." + d) for d in self.tenant_domains)

    def resolve_mailbox(self, value, default):
        if not value:
            return default
        s = str(value)
        found = emails(s)
        if found:
            return found[0]
        s = s.split("\\")[0].strip()
        s = s.rsplit("/", 1)[-1].strip()
        return self.name_to_upn.get(s.lower(), default)

    # -- context ----------------------------------------------------------
    def build_context(self):
        domains = Counter()
        for s in self.si:
            if s["display"] and s["user"]:
                self.name_to_upn.setdefault(s["display"].lower(), s["user"])
            if s["status"] == "success" and "@" in s["user"]:
                domains[s["user"].split("@")[1]] += 1
        for e in self.ual:
            if "@" in e["user"]:
                domains[e["user"].split("@")[1]] += 1
        if not self.tenant_domains:
            self.tenant_domains = {d for d, _ in domains.most_common(10)}
            if self.tenant_domains:
                self.notes.append("Tenant domains inferred from the data: " + ", ".join(sorted(self.tenant_domains))
                                  + ". Pass --tenant-domain to set them explicitly.")
        prof = {}
        for s in self.si:
            p = prof.setdefault(s["user"], {"days": set(), "country_days": defaultdict(set),
                                            "ip_days": defaultdict(set), "dev_days": defaultdict(set),
                                            "ok": 0, "fail": 0})
            if s["status"] == "success" and s["ts"]:
                d = s["ts"].date()
                p["ok"] += 1
                p["days"].add(d)
                if s["country"]:
                    p["country_days"][s["country"]].add(d)
                if s["ip"]:
                    p["ip_days"][s["ip"]].add(d)
                if s["device_id"] and s["compliant"]:
                    p["dev_days"][s["device_id"]].add(d)
            else:
                p["fail"] += 1
        self.profile = prof

    def common_country(self, user, cc):
        if not cc or cc in self.home:
            return True
        p = self.profile.get(user)
        if not p or not p["days"]:
            return False
        return len(p["country_days"].get(cc, ())) / len(p["days"]) >= self.cfg["rare_country_share"]

    def known_device(self, user, dev):
        p = self.profile.get(user)
        return bool(dev and p and len(p["dev_days"].get(dev, ())) >= 3)

    def known_ip(self, user, ip, cc):
        p = self.profile.get(user)
        return bool(p and len(p["ip_days"].get(ip, ())) >= self.cfg["known_ip_days"]
                    and self.common_country(user, cc))

    def where(self, s):
        bits = [b for b in (s["city"], s["country"]) if b]
        asn = s["asn"]
        net = f"AS{asn}" + (f" {self.hosting[asn]}" if asn in self.hosting else "") if asn else ""
        return ", ".join(bits) + (f" ({net})" if net else "")

    # -- sign-in detections -------------------------------------------------
    def detect_signins(self):
        si_rules = [r for r, v in RULES.items() if v[1] == "signin"]
        if not self.si:
            for r in si_rules:
                self.ran(r, "skipped", "no sign-in data loaded")
            return
        cfg = self.cfg
        ok = [s for s in self.si if s["status"] == "success" and s["ts"]]
        has_geo = any(s["country"] for s in self.si)
        has_asn = any(s["asn"] for s in self.si)
        has_sess = any(s["session"] for s in self.si)
        has_risk = any(s["risk_level"] not in ("", "none") or s["risk_events"] for s in self.si)

        # password spray / brute force --------------------------------------
        fails = sorted((s for s in self.si if s["code"] in PW_FAIL_CODES and s["ts"]), key=lambda s: s["ts"])
        by_ip = defaultdict(list)
        for s in fails:
            by_ip[s["ip"]].append(s)
        win = dt.timedelta(minutes=cfg["spray_window_min"])
        for ip, evs in by_ip.items():
            if not ip:
                continue
            cnt, j, best = Counter(), 0, 0
            for e in evs:
                cnt[e["user"]] += 1
                while evs[j]["ts"] < e["ts"] - win:
                    cnt[evs[j]["user"]] -= 1
                    if not cnt[evs[j]["user"]]:
                        del cnt[evs[j]["user"]]
                    j += 1
                best = max(best, len(cnt))
            if best >= cfg["spray_min_users"]:
                users = sorted({e["user"] for e in evs})
                missing = sorted({e["user"] for e in evs if e["code"] == 50034})
                f = self.add("SI-SPRAY", "high", "", evs[0]["ts"], f"Password spray from {ip}",
                             f"{len(evs)} failed sign-ins against {len(users)} accounts from {self.where(evs[0])}, "
                             f"{human(evs[0]['ts'])} to {human(evs[-1]['ts'])}.", ip=ip,
                             reasons=[f"up to {best} distinct accounts failed within {cfg['spray_window_min']} min"]
                             + ([f"{len(missing)} targeted accounts do not exist (username guessing)"] if missing else []),
                             evidence={"accounts targeted": users, "client apps": sorted({e["client_app"] for e in evs if e["client_app"]}),
                                       "user agents": sorted({e["ua"] for e in evs if e["ua"]})[:5],
                                       "first": iso(evs[0]["ts"]), "last": iso(evs[-1]["ts"])}, events=evs)
                self.spray_ips[ip] = (evs[0]["ts"], f)
                self.flag(ip, "password spray source")
        self.ran("SI-SPRAY", "ran")

        by_user_ip = defaultdict(list)
        for s in fails:
            if s["ip"] not in self.spray_ips:
                by_user_ip[(s["user"], s["ip"])].append(s)
        bw = dt.timedelta(minutes=cfg["brute_window_min"])
        for (user, ip), evs in by_user_ip.items():
            j = 0
            for i, e in enumerate(evs):
                while evs[j]["ts"] < e["ts"] - bw:
                    j += 1
                if i - j + 1 >= cfg["brute_min_failures"]:
                    f = self.add("SI-BRUTE", "medium", user, evs[0]["ts"], f"Password guessing against {user}",
                                 f"{len(evs)} failed password attempts from {ip} ({self.where(evs[0])}).", ip=ip,
                                 reasons=[f"≥{cfg['brute_min_failures']} failures within {cfg['brute_window_min']} min"],
                                 evidence={"first": iso(evs[0]["ts"]), "last": iso(evs[-1]["ts"]), "attempts": len(evs)},
                                 events=evs)
                    self.spray_ips[ip] = (evs[0]["ts"], f)
                    self.flag(ip, "password guessing source")
                    break
        self.ran("SI-BRUTE", "ran")

        seen = set()
        for s in ok:
            if s["ip"] in self.spray_ips and s["ts"] >= self.spray_ips[s["ip"]][0] - dt.timedelta(hours=1):
                key = (s["user"], s["ip"])
                if key in seen:
                    continue
                seen.add(key)
                src = self.spray_ips[s["ip"]][1]
                self.add("SI-SPRAY-SUCCESS", "critical", s["user"], s["ts"],
                         f"{s['user']} signed in from the IP that was spraying passwords",
                         f"Successful sign-in to {s['app'] or 'an app'} via {s['client_app'] or 'unknown client'} "
                         f"from {s['ip']} ({self.where(s)}) after the failures in {src['id']}.", ip=s["ip"],
                         reasons=[f"source IP is the subject of {src['id']}"], raw=s["raw"], events=[s], window=True,
                         evidence={"app": s["app"], "client app": s["client_app"], "user agent": s["ua"]})
        self.ran("SI-SPRAY-SUCCESS", "ran")

        # MFA fatigue ---------------------------------------------------------
        den = defaultdict(list)
        for s in self.si:
            if s["ts"] and (s["code"] in MFA_DENIED_CODES or "mfa denied" in s["auth_detail"].lower()):
                den[s["user"]].append(s)
        fw = dt.timedelta(minutes=cfg["fatigue_window_min"])
        for user, evs in den.items():
            evs.sort(key=lambda s: s["ts"])
            clusters, cur = [], [evs[0]]
            for e in evs[1:]:
                if e["ts"] - cur[-1]["ts"] <= fw:
                    cur.append(e)
                else:
                    clusters.append(cur)
                    cur = [e]
            clusters.append(cur)
            for c in clusters:
                if len(c) < cfg["fatigue_min_denials"]:
                    continue
                ips = sorted({e["ip"] for e in c})
                after = [s for s in ok if s["user"] == user and s["ip"] in ips
                         and c[-1]["ts"] <= s["ts"] <= c[-1]["ts"] + dt.timedelta(hours=3)]
                sev = "critical" if after else "high"
                for ip in ips:
                    self.flag(ip, "MFA fatigue source")
                self.add("SI-MFA-FATIGUE", sev, user, c[0]["ts"],
                         f"MFA fatigue against {user}" + (" — then a successful sign-in" if after else ""),
                         f"{len(c)} MFA prompts denied between {human(c[0]['ts'])} and {human(c[-1]['ts'])} from "
                         f"{', '.join(ips)} ({self.where(c[0])}). The password step succeeded, so the attacker "
                         f"has the password." + (" A sign-in from the same IP then succeeded." if after else
                                                 " No success from that IP followed."),
                         ip=ips[0], reasons=["first factor (password) accepted before each MFA prompt"],
                         evidence={"denials": len(c), "source IPs": ips, "first": iso(c[0]["ts"]), "last": iso(c[-1]["ts"])},
                         events=c + after, window=bool(after))
        self.ran("SI-MFA-FATIGUE", "ran")

        # per-sign-in checks --------------------------------------------------
        seen = defaultdict(set)
        for s in ok:
            u, ip, cc = s["user"], s["ip"], s["country"]
            if ip in self.ioc and (u, ip) not in seen["ioc"]:
                seen["ioc"].add((u, ip))
                self.flag(ip, "analyst IOC")
                self.add("SI-IOC", "high", u, s["ts"], f"Sign-in from IOC address {ip}",
                         f"{u} signed in to {s['app']} from {ip}, which is on the supplied IOC list.", ip=ip,
                         raw=s["raw"], events=[s], window=True)
            if s["risk_level"] in ("medium", "high") or s["risk_events"]:
                if (u, ip) not in seen["risk"]:
                    seen["risk"].add((u, ip))
                    sev = "high" if s["risk_level"] == "high" else "medium"
                    self.flag(ip, "Entra risk detection")
                    self.add("SI-RISK", sev, u, s["ts"], f"Risky sign-in for {u} from {self.where(s) or ip}",
                             f"Entra ID rated this successful sign-in '{s['risk_level']}' risk"
                             + (f" ({', '.join(s['risk_events'])})" if s["risk_events"] else "") + ".",
                             ip=ip, reasons=[f"risk event: {r}" for r in s["risk_events"]] or [f"risk level {s['risk_level']}"],
                             evidence={"app": s["app"], "risk level": s["risk_level"], "risk events": s["risk_events"],
                                       "device": s["device_id"] or "(none)", "user agent": s["ua"]},
                             raw=s["raw"], events=[s], window=True)
            if s["asn"] in self.hosting and (u, ip) not in seen["host"]:
                seen["host"].add((u, ip))
                self.flag(ip, f"hosting network ({self.hosting[s['asn']]})")
                self.add("SI-HOSTING", "medium", u, s["ts"], f"{u} signed in from a hosting network",
                         f"Successful sign-in from {ip}, {self.where(s)}. Real users rarely sign in from "
                         f"datacenter address space; attacker proxies and VPS hosts do.", ip=ip,
                         evidence={"ASN": s["asn"], "provider": self.hosting[s["asn"]], "app": s["app"]},
                         raw=s["raw"], events=[s], window=True)
            if cc and not self.common_country(u, cc) and (u, cc) not in seen["cc"]:
                seen["cc"].add((u, cc))
                kd = self.known_device(u, s["device_id"]) and s["compliant"]
                sev = "low" if kd else "medium"
                if not kd:
                    self.flag(ip, f"rare country for {u}")
                p = self.profile.get(u, {})
                days = len(p.get("country_days", {}).get(cc, ()))
                self.add("SI-RARE-COUNTRY", sev, u, s["ts"], f"{u} signed in from {cc}",
                         f"First successful sign-in from {self.where(s)} in this data; {cc} appears on {days} of "
                         f"{len(p.get('days', ()))} active days for this account."
                         + (" The device is a known compliant device, which points to travel." if kd else ""),
                         ip=ip, reasons=["known compliant device — likely travel"] if kd else ["no known device"],
                         evidence={"country": cc, "city": s["city"], "device": s["device_id"] or "(none)",
                                   "app": s["app"], "user agent": s["ua"]},
                         raw=s["raw"], events=[s], window=not kd)
            ua_l = s["ua"].lower()
            for pat, label in UNUSUAL_UA:
                if pat in ua_l and (u, label) not in seen["ua"]:
                    seen["ua"].add((u, label))
                    self.flag(ip, f"unusual user agent ({label})")
                    self.add("SI-UNUSUAL-UA", "medium", u, s["ts"], f"{u} signed in with {label} user agent",
                             f"Successful sign-in to {s['app']} from {ip} ({self.where(s)}) with user agent "
                             f"“{short(s['ua'], 120)}”.", ip=ip, evidence={"user agent": s["ua"], "app": s["app"]},
                             raw=s["raw"], events=[s], window=True)
                    break
        for r in ("SI-IOC", "SI-UNUSUAL-UA"):
            self.ran(r, "ran")
        self.ran("SI-RISK", "ran" if has_risk else "partial", "" if has_risk else "no risk fields in the export")
        self.ran("SI-HOSTING", "ran" if has_asn else "skipped", "" if has_asn else "no ASN column in the export")
        self.ran("SI-RARE-COUNTRY", "ran" if has_geo else "skipped", "" if has_geo else "no location data")

        # session reuse (token replay) ----------------------------------------
        sess = defaultdict(list)
        for s in ok:
            if s["session"]:
                sess[(s["user"], s["session"])].append(s)
        for (u, sid), evs in sess.items():
            ccs = {e["country"] for e in evs if e["country"]}
            if len(ccs) < 2:
                continue
            rare = sorted(c for c in ccs if not self.common_country(u, c))
            sev = "high" if rare else "medium"
            if any(e["asn"] in self.hosting or e["risk_events"] for e in evs):
                sev = "critical" if rare else "high"
            devs = {e["device_id"] for e in evs}
            if len(devs) == 1 and self.known_device(u, next(iter(devs))):
                sev = bump(sev, -1)
            per_ip = {}
            for e in evs:
                d = per_ip.setdefault(e["ip"], {"where": self.where(e), "first": iso(e["ts"]), "last": iso(e["ts"]),
                                                "sign-ins": 0, "client": f"{e['os']} / {e['browser']}".strip(" /")})
                d["sign-ins"] += 1
                d["last"] = iso(e["ts"])
            for e in evs:
                if e["country"] in rare:
                    self.flag(e["ip"], "session replay")
            first_e = min(evs, key=lambda e: e["ts"])
            self.add("SI-SESSION", sev, u, first_e["ts"],
                     f"One session for {u} used from {' and '.join(sorted(ccs))}",
                     f"Session {sid[:8]}… was used from {len(per_ip)} IPs in {len(ccs)} countries. A session cookie "
                     f"moving between countries is the signature of adversary-in-the-middle phishing or token theft.",
                     ip=first_e["ip"], reasons=[f"country unusual for account: {c}" for c in rare],
                     evidence={"session id": sid, "IPs": per_ip}, events=evs, window=True)
        self.ran("SI-SESSION", "ran" if has_sess else "skipped",
                 "" if has_sess else "no session ID column in the export")

        # impossible travel ---------------------------------------------------
        by_user = defaultdict(list)
        for s in ok:
            by_user[s["user"]].append(s)
        travel = {}
        for u, evs in by_user.items():
            evs.sort(key=lambda s: s["ts"])
            for a, b in zip(evs, evs[1:]):
                if a["ip"] == b["ip"] or not a["country"] or not b["country"]:
                    continue
                hrs = max((b["ts"] - a["ts"]).total_seconds() / 3600, 1 / 60)
                km = None
                if None not in (a["lat"], a["lon"], b["lat"], b["lon"]):
                    km = haversine_km(a["lat"], a["lon"], b["lat"], b["lon"])
                    hit = km >= cfg["travel_min_km"] and km / hrs >= cfg["travel_kmh"]
                else:
                    hit = a["country"] != b["country"] and hrs <= cfg["country_hop_hours"]
                if not hit:
                    continue
                key = (u, frozenset((a["country"], b["country"], a["city"], b["city"])))
                if key in travel:
                    travel[key]["evidence"]["occurrences"] += 1
                    continue
                rare = [c for c in (a["country"], b["country"]) if not self.common_country(u, c)]
                sev = "high" if rare else "medium"
                if a["device_id"] and a["device_id"] == b["device_id"] and self.known_device(u, a["device_id"]):
                    sev = bump(sev, -1)
                for e in (a, b):
                    if e["country"] in rare:
                        self.flag(e["ip"], "impossible travel")
                travel[key] = self.add(
                    "SI-TRAVEL", sev, u, b["ts"],
                    f"Impossible travel for {u}: {a['city'] or a['country']} → {b['city'] or b['country']}",
                    (f"{km:,.0f} km in {hrs * 60:.0f} min ({km / hrs:,.0f} km/h)" if km is not None else
                     f"Country changed {a['country']} → {b['country']} in {hrs * 60:.0f} min")
                    + f" between successful sign-ins from {a['ip']} and {b['ip']}.",
                    ip=b["ip"], reasons=[f"country unusual for account: {c}" for c in rare],
                    evidence={"from": f"{a['ip']} {self.where(a)} at {iso(a['ts'])}",
                              "to": f"{b['ip']} {self.where(b)} at {iso(b['ts'])}", "occurrences": 1},
                    events=[a, b], window=bool(rare))
        self.ran("SI-TRAVEL", "ran" if has_geo else "skipped", "" if has_geo else "no location data")

        # legacy auth (after flags are known) ---------------------------------
        seen_l = set()
        for s in ok:
            if s["client_app"].lower() not in LEGACY_CLIENTS:
                continue
            u, ip = s["user"], s["ip"]
            odd = ip in self.flagged or not self.known_ip(u, ip, s["country"])
            key = (u, ip) if odd else (u, "*")
            if key in seen_l:
                continue
            seen_l.add(key)
            if odd:
                self.flag(ip, "legacy auth from new IP")
                self.add("SI-LEGACY", "high", u, s["ts"], f"Legacy authentication for {u} from a new address",
                         f"{s['client_app']} sign-in succeeded from {ip} ({self.where(s)}). Legacy protocols "
                         f"cannot do MFA, so a password alone was enough.", ip=ip,
                         evidence={"client app": s["client_app"], "user agent": s["ua"] or "(none)"},
                         raw=s["raw"], events=[s], window=True)
            else:
                self.add("SI-LEGACY", "low", u, s["ts"], f"{u} uses legacy authentication",
                         f"{s['client_app']} sign-ins succeed for this account from its usual address {ip}. "
                         f"Expected for some service accounts, but the account is exposed to password attacks.",
                         ip=ip, evidence={"client app": s["client_app"]}, events=[s])
        self.ran("SI-LEGACY", "ran")

    # -- audit log detections ----------------------------------------------
    def _finding_ctx(self, sev, user, ts, ip):
        hit, notes = self.ctx(user, ts, ip)
        return (bump(sev) if hit else sev), notes

    def sign_in_windows(self):
        """Every successful sign-in from a flagged IP opens a correlation window, so activity on a later
        day is tied to the attacker's return rather than to the first alert."""
        strong = {ip for ip, r in self.flagged.items() if r}
        for s in self.si:
            if s["status"] == "success" and s["ts"] and s["ip"] in strong:
                self.windows[s["user"]].append((s["ts"], s["ts"] + dt.timedelta(hours=self.cfg["window_hours"]),
                                                f"sign-in from flagged IP {s['ip']} at {human(s['ts'])}"))

    def detect_ual(self):
        ual_rules = [r for r, v in RULES.items() if v[1] == "ual"]
        if not self.ual:
            for r in ual_rules:
                self.ran(r, "skipped", "no audit log data loaded")
            return
        ops = Counter(e["op"].lower() for e in self.ual)
        self._inbox_rules()
        self._mailbox_config()
        self._searches(ops)
        self._mass_delete()
        self._directory(ops)
        self._anon_links()
        self._flagged_activity(ops)

    def _rule_eval(self, name, folder, delete, markread, fwd, cond_text, senders):
        pts, reasons = 0, []
        fl = (folder or "").replace("/", "\\").split("\\")[-1].strip().lower()
        if fl in STRONG_HIDE_FOLDERS:
            pts += 2
            reasons.append(f"moves mail to a folder people rarely open ({folder})")
        elif fl in WEAK_HIDE_FOLDERS:
            pts += 1
            reasons.append(f"moves mail to {folder}")
        elif fl and len(fl) > 30 and " " not in fl:
            pts += 1
            reasons.append("moves mail to a folder referenced only by ID")
        if delete:
            pts += 2
            reasons.append("deletes matching mail")
        if markread:
            pts += 1
            reasons.append("marks matching mail as read")
        ext = [a for a in fwd if self.is_external(a)]
        if ext:
            pts += 3
            reasons.append("forwards or redirects to external address: " + ", ".join(ext))
        elif fwd:
            pts += 1
            reasons.append("forwards or redirects internally: " + ", ".join(fwd))
        kw = sorted({m.lower() for m in KEYWORD_RE.findall(cond_text or "")})
        if kw:
            pts += 2
            reasons.append("matches payment or security terms: " + ", ".join(kw))
        n = (name or "").strip()
        if n == "" or len(n) <= 2 or re.fullmatch(r"[\W_]+", n) or len(set(n.lower())) == 1:
            pts += 2
            reasons.append(f"rule name is meaningless (“{name}”)")
        if senders and (delete or fl in STRONG_HIDE_FOLDERS):
            pts += 1
            reasons.append("hides mail from specific sender(s): " + ", ".join(senders))
        sev = None
        if pts >= 6:
            sev = "critical"
        elif pts >= 4:
            sev = "high"
        elif pts >= 2:
            sev = "medium"
        elif pts == 1:
            sev = "low"
        return sev, reasons, pts

    def _inbox_rules(self):
        for e in self.ual:
            op = e["op"].lower()
            ad = e["data"]
            if op in ("new-inboxrule", "set-inboxrule", "enable-inboxrule"):
                P = name_value_map(cget(ad, "Parameters", []))
                ident = str(P.get("identity", ""))
                name = str(P.get("name") or (ident.split("\\")[-1] if "\\" in ident else "") or
                           str(cget(ad, "ObjectId", "")).split("\\")[-1])
                owner = self.resolve_mailbox(P.get("mailbox") or (ident if "\\" in ident else "")
                                             or cget(ad, "ObjectId", ""), e["user"])
                fwd = []
                for k in ("forwardto", "redirectto", "forwardasattachmentto"):
                    fwd += emails(P.get(k, ""))
                cond = " ".join(str(P.get(k, "")) for k in ("subjectcontainswords", "bodycontainswords",
                                                             "subjectorbodycontainswords", "fromaddresscontainswords",
                                                             "headercontainswords", "from", "recipientaddresscontainswords"))
                senders = emails(P.get("from", "")) + emails(P.get("fromaddresscontainswords", ""))
                folder = str(P.get("movetofolder") or P.get("copytofolder") or "")
                delete = truthy(P.get("deletemessage")) or truthy(P.get("softdeletemessage"))
                markread = truthy(P.get("markasread"))
                detail = {k: v for k, v in P.items() if k not in ("alwaysdeleteoutlookrulesblob", "force")}
            elif op == "updateinboxrules":
                props = name_value_map(cget(ad, "OperationProperties", []))
                ruleop = str(props.get("ruleoperation", "")).lower()
                name = str(props.get("rulename", ""))
                owner = self.resolve_mailbox(cget(ad, "MailboxOwnerUPN"), e["user"])
                if "remove" in ruleop or "delete" in ruleop:
                    self._rule_removed(e, owner, name)
                    continue
                actions = str(props.get("ruleactions", ""))
                al = actions.lower()
                cond = str(props.get("rulecondition", ""))
                m = re.search(r'folder"?\s*[:=]\s*"?([^",}\]]+)', actions, re.I)
                folder = m.group(1) if m else next((f for f in STRONG_HIDE_FOLDERS | WEAK_HIDE_FOLDERS if f in al), "")
                delete = "delete" in al
                markread = "markasread" in al or "mark as read" in al
                fwd = emails(actions) if ("forward" in al or "redirect" in al) else []
                senders = emails(cond)
                detail = props
            elif op in ("remove-inboxrule", "disable-inboxrule"):
                P = name_value_map(cget(ad, "Parameters", []))
                ident = str(P.get("identity", "") or cget(ad, "ObjectId", ""))
                owner = self.resolve_mailbox(P.get("mailbox") or ident, e["user"])
                self._rule_removed(e, owner, ident.split("\\")[-1], disabled=op.startswith("disable"))
                continue
            else:
                continue
            sev, reasons, pts = self._rule_eval(name, folder, delete, markread, fwd, cond, senders)
            if not sev:
                continue
            sev, notes = self._finding_ctx(sev, owner, e["ts"], e["ip"])
            verb = "forwards mail out" if any(self.is_external(a) for a in fwd) else \
                "deletes mail" if delete else "hides mail" if folder else "changes mail handling"
            actor = "" if owner == e["user"] else f" Created by {e['user']}."
            self.add("MBX-INBOX-RULE", sev, owner, e["ts"], f"Inbox rule “{name}” {verb}",
                     f"{e['op']} on {owner} from {e['ip'] or 'unknown IP'}: " + "; ".join(reasons) + "." + actor,
                     ip=e["ip"], reasons=reasons + notes,
                     evidence={"rule name": name, "operation": e["op"], "parameters": detail, "score": pts},
                     raw=ad, events=[e])
        self.ran("MBX-INBOX-RULE", "ran")
        self.ran("MBX-RULE-REMOVED", "ran")

    def _rule_removed(self, e, owner, name, disabled=False):
        self.add("MBX-RULE-REMOVED", "info", owner, e["ts"],
                 f"Inbox rule “{name}” {'disabled' if disabled else 'removed'}",
                 f"{e['op']} by {e['user']} from {e['ip'] or 'unknown IP'}. Usually remediation; if the actor "
                 f"is the attacker it is cleanup.", ip=e["ip"], raw=e["data"], events=[e])

    def _mailbox_config(self):
        for e in self.ual:
            op = e["op"].lower()
            ad = e["data"]
            if op not in ("set-mailbox", "add-mailboxpermission", "add-recipientpermission",
                          "add-mailboxfolderpermission", "set-mailboxfolderpermission",
                          "new-transportrule", "set-transportrule"):
                continue
            P = name_value_map(cget(ad, "Parameters", []))
            if op == "set-mailbox":
                owner = self.resolve_mailbox(P.get("identity") or cget(ad, "ObjectId", ""), e["user"])
                if "forwardingsmtpaddress" in P or "forwardingaddress" in P:
                    raw_t = str(P.get("forwardingsmtpaddress") or P.get("forwardingaddress") or "")
                    if raw_t.strip().lower() in ("", "$null", "null"):
                        self.add("MBX-FORWARDING", "info", owner, e["ts"], f"Forwarding cleared on {owner}",
                                 f"Set-Mailbox by {e['user']} removed mailbox forwarding.", ip=e["ip"], raw=ad, events=[e])
                        continue
                    targets = emails(raw_t) or [raw_t.replace("smtp:", "").replace("SMTP:", "")]
                    ext = any("@" in t and self.is_external(t) for t in targets)
                    keep = truthy(P.get("delivertomailboxandforward"))
                    sev, notes = self._finding_ctx("critical" if ext else "medium", owner, e["ts"], e["ip"])
                    self.add("MBX-FORWARDING", sev, owner, e["ts"],
                             f"{'External' if ext else 'Internal'} forwarding set on {owner}",
                             f"All mail to {owner} is forwarded to {', '.join(targets)}"
                             + (" (a copy stays in the mailbox, so the user notices nothing)" if keep else "")
                             + f". Set by {e['user']} from {e['ip'] or 'unknown IP'}.",
                             ip=e["ip"], reasons=notes, evidence={"forward to": targets, "keep copy": keep},
                             raw=ad, events=[e])
                if P.get("grantsendonbehalfto"):
                    self._delegation(e, owner, str(P.get("grantsendonbehalfto")), "SendOnBehalf", ad)
            elif op in ("add-mailboxpermission", "add-recipientpermission"):
                owner = self.resolve_mailbox(P.get("identity") or cget(ad, "ObjectId", ""), e["user"])
                who = str(P.get("user") or P.get("trustee") or "?")
                self._delegation(e, owner, who, str(P.get("accessrights", "")), ad)
            elif op in ("add-mailboxfolderpermission", "set-mailboxfolderpermission"):
                ident = str(P.get("identity", ""))
                owner = self.resolve_mailbox(ident.split(":")[0], e["user"])
                who = str(P.get("user", "?"))
                rights = str(P.get("accessrights", ""))
                self._delegation(e, owner, who, f"{rights} on {ident}", ad,
                                 broad=who.lower() in ("default", "anonymous") and rights.lower() not in ("none", ""))
            else:
                tgt = []
                for k in ("blindcopyto", "redirectmessageto", "addtorecipients", "copyto"):
                    tgt += emails(P.get(k, ""))
                if not tgt:
                    continue
                ext = [t for t in tgt if self.is_external(t)]
                sev, notes = self._finding_ctx("critical" if ext else "medium", e["user"], e["ts"], e["ip"])
                self.add("MBX-TRANSPORT", sev, e["user"], e["ts"],
                         f"Transport rule “{P.get('name', '?')}” sends copies to {', '.join(tgt)}",
                         f"{e['op']} by {e['user']} from {e['ip'] or 'unknown IP'} redirects or copies mail "
                         f"organisation-wide" + (" to an external address." if ext else "."),
                         ip=e["ip"], reasons=notes, evidence={"parameters": P}, raw=ad, events=[e])
        for r in ("MBX-FORWARDING", "MBX-DELEGATION", "MBX-TRANSPORT"):
            self.ran(r, "ran")

    def _delegation(self, e, owner, who, rights, ad, broad=False):
        sev, notes = self._finding_ctx("high" if broad else "low", owner, e["ts"], e["ip"])
        hit2, notes2 = self.ctx(e["user"], e["ts"], e["ip"])
        if hit2 and not notes:
            sev, notes = bump(sev), notes2
        self.add("MBX-DELEGATION", sev, owner, e["ts"], f"{who} granted {rights or 'access'} on {owner}",
                 f"{e['op']} by {e['user']} from {e['ip'] or 'unknown IP'}."
                 + (" Granting Default/Anonymous access to a folder exposes it to everyone." if broad else
                    " Confirm the change was requested."),
                 ip=e["ip"], reasons=notes, evidence={"grantee": who, "rights": rights, "actor": e["user"]},
                 raw=ad, events=[e])

    def _searches(self, ops):
        per_user = defaultdict(list)
        for e in self.ual:
            if e["op"].lower() not in ("searchqueryperformed", "searchqueryinitiated", "search"):
                continue
            ad = e["data"]
            props = name_value_map(cget(ad, "OperationProperties", []))
            q = str(first(ad, "QueryText", "SearchQuery", "Query") or props.get("querytext") or props.get("searchquery") or "")
            if q:
                per_user[e["user"]].append((e, q))
        for user, items in per_user.items():
            hits = [(e, q) for e, q in items if KEYWORD_RE.search(q)]
            if not hits:
                continue
            e0 = hits[0][0]
            correlated = [self.ctx(user, e["ts"], e["ip"]) for e, _ in hits]
            sev = "high" if any(c[0] for c in correlated) else "medium"
            notes = next((c[1] for c in correlated if c[0]), [])
            self.add("MBX-SEARCH", sev, user, e0["ts"], f"{user} mailbox searched for payment terms",
                     f"{len(hits)} searches for terms such as " + ", ".join(f"“{q}”" for _, q in hits[:5])
                     + ". Attackers search for invoices and bank details to pick a payment to divert.",
                     ip=e0["ip"], reasons=notes,
                     evidence={"queries": [f"{iso(e['ts'])}  {e['ip'] or '-'}  {q}" for e, q in hits]},
                     events=[e for e, _ in hits])
        self.ran("MBX-SEARCH", "ran" if ("searchqueryperformed" in ops or "searchqueryinitiated" in ops) else "partial",
                 "" if ("searchqueryperformed" in ops or "searchqueryinitiated" in ops)
                 else "no SearchQueryPerformed records (needs Audit Premium and search auditing enabled)")

    def _mass_delete(self):
        per_user = defaultdict(list)
        for e in self.ual:
            if e["op"].lower() in ("softdelete", "harddelete", "movetodeleteditems") and e["ts"]:
                items = cget(e["data"], "AffectedItems", [])
                n = len(items) if isinstance(items, list) and items else 1
                per_user[self.resolve_mailbox(cget(e["data"], "MailboxOwnerUPN"), e["user"])].append((e, n))
        w = dt.timedelta(minutes=self.cfg["mass_delete_window_min"])
        for user, evs in per_user.items():
            evs.sort(key=lambda x: x[0]["ts"])
            i = 0
            while i < len(evs):
                j, total = i, 0
                while j < len(evs) and evs[j][0]["ts"] - evs[i][0]["ts"] <= w:
                    total += evs[j][1]
                    j += 1
                if total >= self.cfg["mass_delete_items"]:
                    burst = [x[0] for x in evs[i:j]]
                    folders = Counter()
                    subjects = []
                    for b in burst:
                        for it in cget(b["data"], "AffectedItems", []) or []:
                            folders[str(cget(it, "ParentFolder.Path", "?"))] += 1
                            sj = cget(it, "Subject")
                            if sj and sj not in subjects:
                                subjects.append(sj)
                    ips = sorted({b["ip"] for b in burst if b["ip"]})
                    sev, notes = self._finding_ctx("medium", user, burst[0]["ts"], ips[0] if ips else "")
                    self.add("MBX-MASS-DELETE", sev, user, burst[0]["ts"], f"{total} items deleted from {user}",
                             f"{total} items deleted in {len(burst)} operations between {human(burst[0]['ts'])} and "
                             f"{human(burst[-1]['ts'])}"
                             + (f", mostly from {folders.most_common(1)[0][0]}" if folders else "")
                             + ". Deleting sent fraud mail is a common cover-up step.",
                             ip=ips[0] if ips else "", reasons=notes,
                             evidence={"folders": dict(folders), "subjects": subjects[:10], "IPs": ips},
                             events=burst)
                    i = j
                else:
                    i += 1
        self.ran("MBX-MASS-DELETE", "ran")

    def _directory(self, ops):
        has_aad = any(e["workload"].lower() == "azureactivedirectory" for e in self.ual)
        for e in self.ual:
            op = e["op"]
            ol = op.lower()
            ad = e["data"]
            mods = cget(ad, "ModifiedProperties", []) or []
            mp = name_value_map(mods)
            if ol.startswith("consent to application"):
                perms = str(mp.get("consentaction.permissions", ""))
                scopes = sorted({s.lower() for m in re.findall(r"Scope:\s*([^,\]]+)", perms) for s in m.split()})
                app = ""
                for t in cget(ad, "Target", []) or []:
                    tid = str(cget(t, "ID", ""))
                    if cget(t, "Type") == 1 and tid and not re.fullmatch(r"[0-9a-fA-F-]{36}", tid):
                        app = tid
                        break
                app = app or str(mp.get("targetid.serviceprincipalnames", "")) or str(cget(ad, "ObjectId", "?"))
                admin = truthy(mp.get("consentcontext.isadminconsent"))
                risky = sorted(s for s in scopes if s in RISKY_SCOPES)
                abused = any(a in app.lower() for a in self.abused_apps)
                sev = "critical" if abused else "high" if risky else "medium"
                sev, notes = self._finding_ctx(sev, e["user"], e["ts"], e["ip"])
                reasons = []
                if abused:
                    reasons.append(f"“{app}” is on the list of apps reported in BEC intrusions")
                if risky:
                    reasons.append("grants mailbox / data access: " + ", ".join(risky))
                if admin:
                    reasons.append("admin consent: applies to the whole tenant")
                self.add("ID-CONSENT", sev, e["user"], e["ts"], f"{e['user']} consented to “{app}”",
                         f"OAuth consent granted to {app} with scopes {', '.join(scopes) or '(not recorded)'}. "
                         f"The app keeps access after a password reset until the grant is removed.",
                         ip=e["ip"], reasons=reasons + notes,
                         evidence={"app": app, "service principal": str(cget(ad, "ObjectId", "")), "scopes": scopes,
                                   "admin consent": admin}, raw=ad, events=[e])
            elif re.search(r"security info|authentication method|strongauthentication", ol) or \
                    (ol.startswith("update user") and any("strongauthentication" in k for k in mp)):
                target = self.resolve_mailbox(cget(ad, "ObjectId", ""), e["user"])
                ext = name_value_map(cget(ad, "ExtendedProperties", []))
                detail = str(ext.get("additionaldetails", "")) or ", ".join(k for k in mp if "strongauth" in k)
                sev, notes = self._finding_ctx("medium", target, e["ts"], e["ip"])
                self.add("ID-MFA-CHANGE", sev, target, e["ts"], f"{op.rstrip('.')} — {target}",
                         f"{detail or op}. Attackers add their own authenticator so they can sign back in after "
                         f"a password reset." + (f" Performed by {e['user']}." if e["user"] != target else ""),
                         ip=e["ip"], reasons=notes, evidence={"operation": op, "detail": detail, "actor": e["user"]},
                         raw=ad, events=[e])
            elif ol.startswith("add member to role"):
                target = self.resolve_mailbox(cget(ad, "ObjectId", ""), e["user"])
                role = str(mp.get("role.displayname", "")) or "a directory role"
                sev, notes = self._finding_ctx("high", e["user"], e["ts"], e["ip"])
                self.add("ID-ROLE", sev, target, e["ts"], f"{target} added to {role}",
                         f"Role assignment by {e['user']}. Confirm it was a planned change.", ip=e["ip"],
                         reasons=notes, evidence={"role": role, "actor": e["user"]}, raw=ad, events=[e])
            elif re.search(r"add service principal credentials|certificates and secrets management", ol):
                sev, notes = self._finding_ctx("high", e["user"], e["ts"], e["ip"])
                self.add("ID-APP-CREDS", sev, e["user"], e["ts"], f"Credentials added to an application by {e['user']}",
                         f"{op} on {cget(ad, 'ObjectId', '?')}. New secrets give persistent access outside any user "
                         f"account.", ip=e["ip"], reasons=notes, raw=ad, events=[e])
        for r in ("ID-CONSENT", "ID-MFA-CHANGE", "ID-ROLE", "ID-APP-CREDS"):
            self.ran(r, "ran" if has_aad else "skipped",
                     "" if has_aad else "no AzureActiveDirectory records in the audit export")

    def _anon_links(self):
        for e in self.ual:
            if e["op"].lower() not in ("anonymouslinkcreated", "anonymouslinkupdated"):
                continue
            hit, notes = self.ctx(e["user"], e["ts"], e["ip"])
            if not hit:
                continue
            fname = str(first(e["data"], "SourceFileName", "ObjectId") or "?")
            self.add("SP-ANON-LINK", "medium", e["user"], e["ts"], f"Anonymous link to “{fname}”",
                     f"{e['user']} created an anyone-with-the-link share during suspicious activity. Attackers "
                     f"host phishing lures in the victim's OneDrive to send to the victim's contacts.", ip=e["ip"],
                     reasons=notes, evidence={"file": str(cget(e['data'], 'ObjectId', ''))}, raw=e["data"], events=[e])
        self.ran("SP-ANON-LINK", "ran")

    def _flagged_activity(self, ops):
        per_user = defaultdict(list)
        for e in self.ual:
            if e["ip"] and e["ip"] in self.flagged:
                per_user[self.resolve_mailbox(cget(e["data"], "MailboxOwnerUPN"), e["user"])].append(e)
        for user, evs in per_user.items():
            evs.sort(key=lambda e: e["ts"])
            opc = Counter(e["op"] for e in evs)
            items = sum(int(cget(e["data"], "OperationCount", 1) or 1) for e in evs if e["op"] == "MailItemsAccessed")
            sent = [str(cget(e["data"], "Item.Subject", "")) for e in evs if e["op"] in ("Send", "SendAs", "SendOnBehalf")]
            files = sorted({str(cget(e["data"], "SourceFileName", "")) for e in evs
                            if e["op"].startswith("File") and cget(e["data"], "SourceFileName")})
            ips = sorted({e["ip"] for e in evs})
            sev = "critical" if sent else "high"
            parts = [f"{n}× {op}" for op, n in opc.most_common(8)]
            self.add("MBX-FLAGGED-IP", sev, user, evs[0]["ts"], f"Mailbox activity for {user} from flagged IPs",
                     f"{len(evs)} audit events from {', '.join(ips)} between {human(evs[0]['ts'])} and "
                     f"{human(evs[-1]['ts'])}: {', '.join(parts)}."
                     + (f" About {items} mail items were read." if items else "")
                     + (f" {len(sent)} message(s) were sent." if sent else ""),
                     ip=ips[0], reasons=[f"{ip}: {', '.join(sorted(self.flagged[ip]))}" for ip in ips],
                     evidence={"operations": dict(opc), "mail items accessed": items, "sent subjects": sent,
                               "files": files, "first": iso(evs[0]["ts"]), "last": iso(evs[-1]["ts"])},
                     events=evs)
        self.ran("MBX-FLAGGED-IP", "ran" if "mailitemsaccessed" in ops else "partial",
                 "" if "mailitemsaccessed" in ops else "no MailItemsAccessed records, so mail reads are not visible")

    # -- run ------------------------------------------------------------------
    def run(self):
        self.build_context()
        self.detect_signins()
        self.sign_in_windows()
        self.detect_ual()
        self.findings.sort(key=lambda f: (f["ts"] or dt.datetime.min.replace(tzinfo=UTC)))
        renum = {}
        for i, f in enumerate(self.findings, 1):
            renum[f["id"]] = f"F{i:04d}"
            f["id"] = renum[f["id"]]
        for f in self.findings:
            f["reasons"] = [re.sub(r"\bF\d{4}\b", lambda m: renum.get(m.group(0), m.group(0)), r) for r in f["reasons"]]
            f["summary"] = re.sub(r"\bF\d{4}\b", lambda m: renum.get(m.group(0), m.group(0)), f["summary"])
        for e in self.ual + self.si:
            if e.get("fids"):
                e["fids"] = [renum.get(x, x) for x in e["fids"]]
        return self.findings


# --------------------------------------------------------------------------
# scoring, actions, report assembly
# --------------------------------------------------------------------------


def verdict(score):
    if score >= 60:
        return "Likely compromised"
    if score >= 25:
        return "Suspicious"
    if score > 0:
        return "Review"
    return "No indicators"


def ps(s):
    return "'" + str(s).replace("'", "''") + "'"


def actions_for(user, fs, v):
    acts = []
    rules = {f["rule"] for f in fs}
    if v in ("Likely compromised", "Suspicious") and rules - {"SI-MFA-FATIGUE", "SI-LEGACY", "MBX-DELEGATION"}:
        acts.append({"title": "Contain the account",
                     "text": "Revoke sessions and refresh tokens first, then reset the password. A reset alone "
                             "does not end a replayed session.",
                     "cmd": f"Revoke-MgUserSignInSession -UserId {ps(user)}"})
    elif "SI-MFA-FATIGUE" in rules:
        acts.append({"title": "Reset the password",
                     "text": "The password step succeeded before every denied prompt, so the attacker has it. Reset it "
                             "and confirm number matching is enforced for push notifications.", "cmd": ""})
    removed = {}
    for f in fs:
        if f["rule"] == "MBX-RULE-REMOVED":
            nm = f["title"].split("“", 1)[-1].rsplit("”", 1)[0]
            actor = re.match(r"\S+ by (\S+)", f["summary"])
            removed[nm] = (actor.group(1) if actor else "someone", f["ts"])
    for f in fs:
        if f["rule"] == "MBX-INBOX-RULE" and f["severity"] == "low":
            n = f["evidence"].get("rule name", "")
            acts.append({"title": f"Confirm inbox rule “{n}” is the user's own",
                         "text": "Weak signal on its own; ask the user before changing it.",
                         "cmd": f"Get-InboxRule -Mailbox {ps(user)} | Where-Object {{ $_.Name -eq {ps(n)} }} | Format-List *"})
        elif f["rule"] == "MBX-INBOX-RULE":
            n = f["evidence"].get("rule name", "")
            gone = removed.get(n)
            acts.append({"title": f"Remove inbox rule “{n}”",
                         "text": (f"Already removed by {gone[0]} at {human(gone[1])}; confirm it is gone and was "
                                  f"exported first." if gone else
                                  "Export the rule first so the evidence is preserved, then remove it."),
                         "cmd": f"Get-InboxRule -Mailbox {ps(user)} | Where-Object {{ $_.Name -eq {ps(n)} }} | "
                                f"Format-List * | Out-File rule_{re.sub(r'[^A-Za-z0-9]', '_', n) or 'x'}.txt\n"
                                f"Get-InboxRule -Mailbox {ps(user)} | Where-Object {{ $_.Name -eq {ps(n)} }} | "
                                f"Remove-InboxRule -Confirm:$false"})
        elif f["rule"] == "MBX-FORWARDING" and f["severity"] != "info":
            acts.append({"title": "Remove mailbox forwarding",
                         "text": "Forwarding sends every new message to " + ", ".join(f["evidence"].get("forward to", [])) + ".",
                         "cmd": f"Set-Mailbox -Identity {ps(user)} -ForwardingSmtpAddress $null -ForwardingAddress $null "
                                f"-DeliverToMailboxAndForward $false"})
        elif f["rule"] == "ID-CONSENT":
            sp = f["evidence"].get("service principal", "")
            acts.append({"title": f"Revoke the consent to “{f['evidence'].get('app')}”",
                         "text": "OAuth grants survive password resets. Review the app's sign-ins, then remove the grant "
                                 "(or delete the service principal if nobody else uses it).",
                         "cmd": (f"Get-MgOauth2PermissionGrant -Filter \"clientId eq '{sp}'\" | "
                                 f"ForEach-Object {{ Remove-MgOauth2PermissionGrant -OAuth2PermissionGrantId $_.Id }}")
                         if re.fullmatch(r"[0-9a-fA-F-]{36}", sp or "") else ""})
        elif f["rule"] == "ID-MFA-CHANGE":
            acts.append({"title": "Review authentication methods",
                         "text": f"A method was registered at {human(f['ts'])}. Remove any method the user does not "
                                 f"recognise, then require re-registration.",
                         "cmd": f"Get-MgUserAuthenticationMethod -UserId {ps(user)}"})
        elif f["rule"] == "MBX-FLAGGED-IP" and f["evidence"].get("sent subjects"):
            s0 = f["evidence"]["first"][:10]
            acts.append({"title": "Find and recall the fraudulent mail",
                         "text": "Messages were sent from attacker infrastructure. Trace them, warn every external "
                                 "recipient by phone, and tell finance to hold payments to changed bank details.",
                         "cmd": f"Get-MessageTraceV2 -SenderAddress {ps(user)} -StartDate {s0} "
                                f"-EndDate {(parse_ts(f['evidence']['last']) + dt.timedelta(days=1)).date()}"})
        elif f["rule"] == "MBX-FLAGGED-IP" and f["evidence"].get("mail items accessed"):
            acts.append({"title": "Scope what was read",
                         "text": "Use MailItemsAccessed for the attacker IPs to list the messages opened; this drives "
                                 "any notification decision.", "cmd": ""})
        elif f["rule"] == "MBX-MASS-DELETE":
            acts.append({"title": "Recover the deleted items",
                         "text": "Deleted sent items often hold the fraudulent messages themselves.",
                         "cmd": f"Get-RecoverableItems -Identity {ps(user)} -FilterStartTime "
                                f"'{f['ts'].strftime('%m/%d/%Y %H:%M')}'"})
        elif f["rule"] == "SP-ANON-LINK":
            acts.append({"title": f"Remove the anonymous link to {f['evidence'].get('file', '').rsplit('/', 1)[-1]}",
                         "text": "Treat the file as a phishing lure: preserve it, then remove the link.", "cmd": ""})
        elif f["rule"] == "SI-LEGACY" and f["severity"] != "low":
            acts.append({"title": "Block legacy authentication",
                         "text": "Disable SMTP AUTH for this mailbox (or move the device to a connector) and block "
                                 "legacy authentication with Conditional Access.",
                         "cmd": f"Set-CASMailbox -Identity {ps(user)} -SmtpClientAuthenticationDisabled $true"})
        elif f["rule"] == "MBX-DELEGATION":
            acts.append({"title": "Confirm the delegation was authorised",
                         "text": f"{f['evidence'].get('grantee')} was granted {f['evidence'].get('rights')} by "
                                 f"{f['evidence'].get('actor')}.", "cmd": f"Get-MailboxPermission -Identity {ps(user)}"})
    order = ["Contain", "Reset", "Revoke the consent", "Review authentication", "Remove inbox", "Remove mailbox",
             "Block legacy", "Find and recall", "Scope", "Recover", "Remove the anonymous", "Confirm"]
    acts.sort(key=lambda x: next((i for i, p in enumerate(order) if x["title"].startswith(p)), len(order)))
    seen, out = set(), []
    for x in acts:
        k = (x["title"], x["cmd"])
        if k not in seen:
            seen.add(k)
            out.append(x)
    return out


def build_report(an, ual, signins, inputs, warnings, args_meta):
    findings = an.findings
    users = defaultdict(list)
    for f in findings:
        if f["user"]:
            users[f["user"]].append(f)
    user_rows = []
    for u, fs in users.items():
        score = min(100, sum(SEV_POINTS[f["severity"]] for f in fs))
        v = verdict(score)
        strong = [f for f in fs if sev_rank(f["severity"]) >= 2]
        p = an.profile.get(u, {})
        ccs = Counter({c: len(d) for c, d in p.get("country_days", {}).items()})
        ip_c = Counter()
        for s in signins:
            if s["user"] == u and s["status"] == "success":
                ip_c[s["ip"]] += 1
        user_rows.append({
            "user": u, "score": score, "verdict": v, "findings": [f["id"] for f in fs],
            "rules": sorted({f["rule"] for f in fs}),
            "first": iso(min(f["ts"] for f in strong)) if strong else "",
            "last": iso(max(f["ts"] for f in strong)) if strong else "",
            "top": sorted(fs, key=lambda f: -sev_rank(f["severity"]))[0]["title"],
            "actions": actions_for(u, sorted(fs, key=lambda f: f["ts"]), v),
            "profile": {"active days": len(p.get("days", ())), "countries (days)": dict(ccs.most_common(6)),
                        "top IPs": [f"{ip} ({n})" for ip, n in ip_c.most_common(6)],
                        "known devices": len([d for d, days in p.get("dev_days", {}).items() if len(days) >= 3]),
                        "failed sign-ins": p.get("fail", 0)},
        })
    user_rows.sort(key=lambda r: (-r["score"], r["user"]))

    # IPs
    ipt = {}
    for s in signins:
        if not s["ip"]:
            continue
        d = ipt.setdefault(s["ip"], {"ip": s["ip"], "users": set(), "country": s["country"], "city": s["city"],
                                     "asn": s["asn"], "ok": 0, "fail": 0, "ual": 0, "first": s["ts"], "last": s["ts"]})
        d["users"].add(s["user"])
        d["ok" if s["status"] == "success" else "fail"] += 1
        if s["ts"]:
            d["first"] = min(filter(None, [d["first"], s["ts"]]))
            d["last"] = max(filter(None, [d["last"], s["ts"]]))
    for e in ual:
        if not e["ip"]:
            continue
        d = ipt.setdefault(e["ip"], {"ip": e["ip"], "users": set(), "country": "", "city": "", "asn": None,
                                     "ok": 0, "fail": 0, "ual": 0, "first": e["ts"], "last": e["ts"]})
        d["users"].add(e["user"])
        d["ual"] += 1
        if e["ts"]:
            d["first"] = min(filter(None, [d["first"], e["ts"]]))
            d["last"] = max(filter(None, [d["last"], e["ts"]]))
    ip_rows = []
    for ip, d in ipt.items():
        ip_rows.append({"ip": ip, "flags": sorted(an.flagged.get(ip, [])), "country": d["country"], "city": d["city"],
                        "asn": d["asn"] or "", "provider": an.hosting.get(d["asn"], "") if d["asn"] else "",
                        "users": sorted(d["users"]), "ok": d["ok"], "fail": d["fail"], "ual": d["ual"],
                        "first": iso(d["first"]), "last": iso(d["last"]),
                        "ioc": ip in an.ioc})
    ip_rows.sort(key=lambda r: (-len(r["flags"]), -(r["ok"] + r["fail"] + r["ual"])))

    # timeline
    tl = []
    for e in sorted(ual + signins, key=lambda e: e["ts"] or dt.datetime.min.replace(tzinfo=UTC)):
        if e["src"] == "UAL":
            tl.append([iso(e["ts"]), "UAL", e["user"], e["op"], e["ip"], "", ual_detail(e),
                       1 if (e["ip"] in an.flagged or e.get("fids")) else 0, e.get("fids", [])])
        else:
            st = e["status"] + (f" {e['code']}" if e["code"] not in (0, None) else "")
            det = " · ".join(x for x in (e["app"], e["client_app"], st,
                                         "/".join(x for x in (e["os"], e["browser"]) if x),
                                         ("risk " + e["risk_level"]) if e["risk_level"] not in ("none", "") else "",
                                         "" if e["interactive"] is not False else "non-interactive") if x)
            tl.append([iso(e["ts"]), "Sign-in", e["user"], "Sign-in " + e["status"], e["ip"],
                       e["country"], det, 1 if (e["ip"] in an.flagged or e.get("fids")) else 0, e.get("fids", [])])

    # coverage
    ts_u = [e["ts"] for e in ual if e["ts"]]
    ts_s = [s["ts"] for s in signins if s["ts"]]
    cov_notes = list(an.notes)
    ops = Counter(e["op"] for e in ual)
    if signins and all(s.get("from_ual") for s in signins):
        cov_notes.append("No Entra sign-in export was loaded; sign-ins were rebuilt from UAL UserLoggedIn records, "
                         "which carry no location, ASN or risk data. Load the Entra sign-in logs for full coverage.")
    elif not signins:
        cov_notes.append("No sign-in data: sign-in detections and IP correlation did not run.")
    if signins and not any(s["interactive"] is False for s in signins):
        cov_notes.append("No non-interactive sign-ins loaded. Token replay mostly shows up there; export them too.")
    if ual and "MailItemsAccessed" not in ops:
        cov_notes.append("No MailItemsAccessed records: you cannot see which messages were read (Audit Premium / E5 "
                         "or Microsoft's expanded logging).")
    if ts_u and ts_s:
        if max(ts_s) < min(ts_u) or max(ts_u) < min(ts_s):
            cov_notes.append("The audit log and sign-in exports do not overlap in time, so correlation is limited.")
        else:
            gap = (min(ts_s) - min(ts_u)).days
            if gap > 2:
                cov_notes.append(f"Sign-in data starts {gap} days after the audit data. Entra keeps sign-ins for 30 "
                                 f"days on P1/P2 (7 days on free), so early activity has no sign-in context.")
    if not ual:
        cov_notes.append("No audit log data: mailbox, OAuth and MFA-change detections did not run.")

    sev_counts = Counter(f["severity"] for f in findings)
    meta = dict(args_meta)
    meta.update({
        "tool": TOOL, "version": __version__, "generated": iso(dt.datetime.now(UTC)),
        "ual_range": [iso(min(ts_u)), iso(max(ts_u))] if ts_u else [],
        "signin_range": [iso(min(ts_s)), iso(max(ts_s))] if ts_s else [],
        "counts": {"ual": len(ual), "signins": len(signins), "findings": len(findings),
                   "users": len(user_rows), "flagged_ips": len(an.flagged),
                   "likely": sum(1 for r in user_rows if r["verdict"] == "Likely compromised"),
                   "suspicious": sum(1 for r in user_rows if r["verdict"] == "Suspicious"),
                   "severity": {s: sev_counts.get(s, 0) for s in SEVERITIES}},
        "tenant_domains": sorted(an.tenant_domains), "home_countries": sorted(an.home),
    })
    return {
        "meta": meta,
        "findings": [finding_out(f) for f in findings],
        "users": user_rows,
        "ips": ip_rows,
        "timeline": tl,
        "coverage": {
            "inputs": inputs,
            "rules": [{"rule": r, "name": v[0], "source": v[1], "mitre": v[2],
                       "status": an.rule_status.get(r, ("not run", ""))[0],
                       "note": an.rule_status.get(r, ("", ""))[1],
                       "hits": sum(1 for f in findings if f["rule"] == r)} for r, v in RULES.items()],
            "notes": cov_notes, "warnings": warnings,
            "operations": ops.most_common(40),
        },
    }


def ual_detail(e):
    ad, op = e["data"], e["op"]
    ol = op.lower()
    if ol in ("new-inboxrule", "set-inboxrule", "set-mailbox", "add-mailboxpermission", "remove-inboxrule",
              "new-transportrule", "set-transportrule", "add-recipientpermission", "add-mailboxfolderpermission"):
        P = name_value_map(cget(ad, "Parameters", []))
        return "; ".join(f"{k}={short(str(v), 60)}" for k, v in P.items()
                         if k not in ("alwaysdeleteoutlookrulesblob", "force", "confirm"))
    if ol == "updateinboxrules":
        P = name_value_map(cget(ad, "OperationProperties", []))
        return "; ".join(f"{k}={short(str(v), 60)}" for k, v in P.items())
    if ol == "mailitemsaccessed":
        mp = name_value_map(cget(ad, "OperationProperties", []))
        fol = ", ".join(str(cget(f, "Path", "")) for f in (cget(ad, "Folders", []) or [])[:3])
        return f"{mp.get('mailaccesstype', '')} {cget(ad, 'OperationCount', '')} item(s) {fol} · {short(str(cget(ad, 'ClientInfoString', '')), 60)}"
    if ol in ("send", "sendas", "sendonbehalf"):
        return f"“{cget(ad, 'Item.Subject', '')}”"
    if ol in ("softdelete", "harddelete", "movetodeleteditems"):
        items = cget(ad, "AffectedItems", []) or []
        return f"{len(items)} item(s) " + ", ".join(sorted({str(cget(i, 'ParentFolder.Path', '')) for i in items}))
    if ol.startswith("searchquery"):
        return f"query “{first(ad, 'QueryText', 'SearchQuery') or ''}”"
    if ol.startswith("consent to application"):
        for t in cget(ad, "Target", []) or []:
            if cget(t, "Type") == 1:
                return f"app “{cget(t, 'ID')}”"
    if ol.startswith("file") or "link" in ol:
        return str(first(ad, "SourceFileName", "ObjectId") or "")
    ext = name_value_map(cget(ad, "ExtendedProperties", []))
    if ext.get("additionaldetails"):
        return str(ext["additionaldetails"])
    obj = cget(ad, "ObjectId")
    return f"target {obj}" if obj else ""


def finding_out(f):
    raw = f["raw"]
    if raw is not None:
        s = json.dumps(raw, default=str)
        raw = raw if len(s) < 20000 else {"truncated": s[:20000]}
    return {k: (iso(v) if k == "ts" else v) for k, v in f.items() if k != "raw"} | {"raw": raw}


def write_outputs(report, outdir, html=True):
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "findings.json").write_text(json.dumps({"meta": report["meta"], "users": report["users"],
                                                      "findings": report["findings"]}, indent=2, default=str),
                                          encoding="utf-8")
    with open(outdir / "findings.csv", "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "time_utc", "severity", "rule", "user", "ip", "title", "summary", "reasons", "mitre"])
        for f in report["findings"]:
            w.writerow([f["id"], f["ts"], f["severity"], f["rule"], f["user"], f["ip"], f["title"], f["summary"],
                        " | ".join(f["reasons"]), f["mitre"]])
    with open(outdir / "timeline.csv", "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["time_utc", "source", "user", "operation", "ip", "country", "detail", "flagged", "findings"])
        for r in report["timeline"]:
            w.writerow(r[:7] + ["yes" if r[7] else "", " ".join(r[8])])
    if html:
        data = json.dumps(report, default=str, separators=(",", ":")).replace("</", "<\\/")
        page = HTML_TEMPLATE.replace("__TITLE__", _esc(report["meta"].get("case") or "M365 BEC triage"))
        page = page.replace("__DATA__", data)
        (outdir / "report.html").write_text(page, encoding="utf-8")


def _esc(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;"))


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="bec_triage.py",
        description="Offline triage of Microsoft 365 business email compromise from UAL and Entra sign-in exports.",
        epilog="Example: python3 bec_triage.py ./evidence -o ./report --case 'INC-1042 Harborline' --home-country US")
    ap.add_argument("inputs", nargs="+", help="export files or folders (CSV / JSON / JSONL)")
    ap.add_argument("-o", "--out", help="output folder (default: bec-triage-<timestamp>)")
    ap.add_argument("--case", default="", help="case name shown on the report")
    ap.add_argument("--home-country", action="append", help="ISO country code(s) where users normally are (default US)")
    ap.add_argument("--tenant-domain", action="append", help="accepted domain(s); otherwise inferred from the data")
    ap.add_argument("--ioc-ips", help="file with one known-bad IP per line")
    ap.add_argument("--hosting-asn", action="append", default=[], help="extra hosting ASN, e.g. 12345=ExampleHost")
    ap.add_argument("--abused-app", action="append", default=[], help="extra OAuth app name to treat as known-abused")
    ap.add_argument("--since", help="ignore events before this UTC date/time (YYYY-MM-DD[THH:MM])")
    ap.add_argument("--until", help="ignore events after this UTC date/time")
    ap.add_argument("--window-hours", type=int, default=DEFAULTS["window_hours"],
                    help="hours after a suspicious sign-in in which activity is correlated (default 24)")
    ap.add_argument("--no-html", action="store_true", help="write JSON/CSV only")
    ap.add_argument("-q", "--quiet", action="store_true")
    ap.add_argument("--version", action="version", version=f"{TOOL} {__version__}")
    a = ap.parse_args(argv)

    warnings = []

    def warn(msg):
        warnings.append(msg)
        if not a.quiet:
            print(f"  ! {msg}", file=sys.stderr)

    cfg = dict(DEFAULTS)
    cfg["home_countries"] = [c.upper() for c in (a.home_country or DEFAULTS["home_countries"])]
    cfg["tenant_domains"] = a.tenant_domain or []
    cfg["window_hours"] = a.window_hours
    ioc = set()
    if a.ioc_ips:
        for line in Path(a.ioc_ips).read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.split("#")[0].strip()
            if line:
                ioc.add(norm_ip(line))
    hosting = {}
    for h in a.hosting_asn:
        k, _, v = h.partition("=")
        if to_int(k.replace("AS", "").replace("as", "")):
            hosting[to_int(k.replace("AS", "").replace("as", ""))] = v or "custom"

    t0 = dt.datetime.now(UTC)
    if not a.quiet:
        print(f"{TOOL} {__version__} — reading inputs")
    ual, signins, inputs = load_inputs(a.inputs, warn)

    def dedupe(events, key):
        seen, out = set(), []
        for e in events:
            k = key(e)
            if k and k in seen:
                continue
            seen.add(k)
            out.append(e)
        return out, len(events) - len(out)

    ual, du = dedupe(ual, lambda e: str(cget(e["data"], "Id", "")) or None)
    signins, ds = dedupe(signins, lambda s: (s["rid"], iso(s["ts"]), s["ip"], s["user"]) if s["rid"] else None)
    if du or ds:
        warn(f"Removed duplicate records (overlapping exports): {du} audit, {ds} sign-in")
    if not signins:
        logons = [e for e in ual if e["op"].lower() in ("userloggedin", "userloginfailed")]
        if logons:
            signins = [signin_from_ual_logon(e) for e in logons]
    ual = [e for e in ual if e["op"].lower() not in ("userloggedin", "userloginfailed")] if any(
        s.get("from_ual") for s in signins) else ual

    lo = parse_ts(a.since) if a.since else None
    hi = parse_ts(a.until) if a.until else None
    if a.since and len(a.since) <= 10 and lo is None:
        lo = parse_ts(a.since + "T00:00:00")
    if a.until and len(a.until) <= 10:
        hi = parse_ts(a.until + "T23:59:59")
    if lo or hi:
        ual = [e for e in ual if e["ts"] and (not lo or e["ts"] >= lo) and (not hi or e["ts"] <= hi)]
        signins = [s for s in signins if s["ts"] and (not lo or s["ts"] >= lo) and (not hi or s["ts"] <= hi)]
    missing_ts = sum(1 for e in ual + signins if not e["ts"])
    if missing_ts:
        warn(f"{missing_ts} record(s) had no parseable timestamp and are excluded from time-based checks")

    allev = sorted(ual + signins, key=lambda e: e["ts"] or dt.datetime.min.replace(tzinfo=UTC))
    for i, e in enumerate(allev):
        e["eid"] = i
    if not ual and not signins:
        print("No usable records found. Check that the inputs are UAL or Entra sign-in exports.", file=sys.stderr)
        return 2

    an = Analyzer(ual, signins, cfg, ioc, hosting, a.abused_app)
    an.run()
    meta = {"case": a.case, "inputs_arg": [str(x) for x in a.inputs], "window_hours": cfg["window_hours"],
            "since": a.since or "", "until": a.until or "",
            "runtime_s": round((dt.datetime.now(UTC) - t0).total_seconds(), 2)}
    report = build_report(an, ual, signins, inputs, warnings, meta)
    outdir = Path(a.out or f"bec-triage-{dt.datetime.now().strftime('%Y%m%d-%H%M%S')}")
    write_outputs(report, outdir, html=not a.no_html)

    if not a.quiet:
        c = report["meta"]["counts"]
        print(f"  parsed {c['ual']} audit and {c['signins']} sign-in records; {c['findings']} findings")
        sv = c["severity"]
        print(f"  severity: {sv['critical']} critical, {sv['high']} high, {sv['medium']} medium, "
              f"{sv['low']} low, {sv['info']} info")
        print()
        for r in report["users"][:15]:
            print(f"  {r['score']:>3}  {r['verdict']:<19} {r['user']}")
        print(f"\n  report: {outdir / 'report.html'}" if not a.no_html else f"\n  output: {outdir}")
    return 0


# --------------------------------------------------------------------------
# HTML report template (self-contained, no external resources)
# --------------------------------------------------------------------------
HTML_TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
:root{
  --bg:#f6f5f2;--panel:#ffffff;--panel2:#faf9f7;--ink:#1c1d21;--muted:#62656e;--faint:#8b8e96;--line:#e4e2dd;
  --accent:#1f5fae;--accent-soft:#e8f0fa;--row:#fbfaf8;--flag:#fff4e5;--code:#f1efea;
  --crit:#b3261e;--crit-bg:#fbe9e7;--high:#c2570c;--high-bg:#fdeee2;--med:#9a6b00;--med-bg:#fbf3dc;
  --low:#3c6e8f;--low-bg:#e7f0f6;--info:#6b6f78;--info-bg:#eeeef0;--ok:#2f7a4a;
  --mono:ui-monospace,SFMono-Regular,"Cascadia Mono",Menlo,Consolas,monospace;
  --sans:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){
  --bg:#141518;--panel:#1c1e22;--panel2:#202227;--ink:#e8e8ea;--muted:#a3a6ad;--faint:#7c7f87;--line:#2e3036;
  --accent:#7fb0ef;--accent-soft:#1f2a38;--row:#1f2125;--flag:#2d2416;--code:#25272c;
  --crit:#ff8a80;--crit-bg:#3a1f1d;--high:#ffab6b;--high-bg:#3a2717;--med:#e6c25a;--med-bg:#332b14;
  --low:#8cc2e6;--low-bg:#1b2a35;--info:#a3a6ad;--info-bg:#2a2c31;--ok:#7fd29b;}}
:root[data-theme="dark"]{
  --bg:#141518;--panel:#1c1e22;--panel2:#202227;--ink:#e8e8ea;--muted:#a3a6ad;--faint:#7c7f87;--line:#2e3036;
  --accent:#7fb0ef;--accent-soft:#1f2a38;--row:#1f2125;--flag:#2d2416;--code:#25272c;
  --crit:#ff8a80;--crit-bg:#3a1f1d;--high:#ffab6b;--high-bg:#3a2717;--med:#e6c25a;--med-bg:#332b14;
  --low:#8cc2e6;--low-bg:#1b2a35;--info:#a3a6ad;--info-bg:#2a2c31;--ok:#7fd29b;}
*{box-sizing:border-box}
html,body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 var(--sans)}
a{color:var(--accent)}
.wrap{max-width:1240px;margin:0 auto;padding:0 20px}
header{background:var(--panel);border-bottom:1px solid var(--line)}
header .wrap{padding-top:22px;padding-bottom:0}
.eyebrow{font:600 11px/1 var(--sans);letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}
h1{font-size:24px;margin:6px 0 4px;letter-spacing:-.01em}
.sub{color:var(--muted);font-size:13px}
.sub span+span:before{content:"·";margin:0 8px;color:var(--faint)}
.banner{margin:14px 0 0;padding:8px 12px;border-radius:6px;background:var(--accent-soft);color:var(--ink);font-size:13px}
nav{display:flex;gap:2px;margin-top:16px;overflow-x:auto}
nav button{border:0;background:none;color:var(--muted);font:500 14px var(--sans);padding:10px 14px;border-bottom:2px solid transparent;cursor:pointer;white-space:nowrap}
nav button[aria-selected="true"]{color:var(--ink);border-bottom-color:var(--accent)}
nav button .n{font:12px var(--mono);color:var(--faint);margin-left:4px}
.theme{position:absolute;right:20px;top:20px;border:1px solid var(--line);background:var(--panel2);color:var(--muted);border-radius:6px;padding:4px 8px;cursor:pointer;font-size:12px}
header{position:relative}
main{padding:22px 0 60px}
section.tab{display:none}section.tab.on{display:block}
h2{font-size:16px;margin:26px 0 10px}h2:first-child{margin-top:0}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.kpi{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px 14px}
.kpi .v{font:600 26px/1.1 var(--sans);font-variant-numeric:tabular-nums}
.kpi .l{color:var(--muted);font-size:12px;margin-top:4px}
.kpi.alert .v{color:var(--crit)}
.card{background:var(--panel);border:1px solid var(--line);border-radius:8px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;font-weight:600;color:var(--muted);font-size:12px;padding:8px 10px;border-bottom:1px solid var(--line);background:var(--panel2);position:sticky;top:0}
td{padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
tr:last-child td{border-bottom:0}
.tscroll{overflow-x:auto}
.mono{font-family:var(--mono);font-size:12px}
.muted{color:var(--muted)}.faint{color:var(--faint)}
.sev{display:inline-block;font:600 11px/1 var(--sans);text-transform:uppercase;letter-spacing:.04em;padding:4px 7px;border-radius:4px;white-space:nowrap}
.sev.critical{color:var(--crit);background:var(--crit-bg)}.sev.high{color:var(--high);background:var(--high-bg)}
.sev.medium{color:var(--med);background:var(--med-bg)}.sev.low{color:var(--low);background:var(--low-bg)}.sev.info{color:var(--info);background:var(--info-bg)}
.verdict{display:inline-block;font-weight:600;font-size:12px;padding:3px 8px;border-radius:999px;white-space:nowrap}
.v-likely{color:var(--crit);background:var(--crit-bg)}.v-susp{color:var(--high);background:var(--high-bg)}.v-review{color:var(--low);background:var(--low-bg)}
.bar{height:6px;background:var(--line);border-radius:3px;width:110px;overflow:hidden;display:inline-block;vertical-align:middle;margin-left:8px}
.bar i{display:block;height:100%;background:var(--crit)}
.chip{display:inline-block;font:11px/1.4 var(--mono);padding:1px 6px;border-radius:4px;background:var(--code);color:var(--muted);margin:1px 3px 1px 0;white-space:nowrap}
.chip.ip{color:var(--ink)}.chip.flag{background:var(--high-bg);color:var(--high)}
.clickable{cursor:pointer}.clickable:hover td{background:var(--row)}
.filters{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:12px}
.filters input[type=search],.filters select{background:var(--panel);color:var(--ink);border:1px solid var(--line);border-radius:6px;padding:6px 9px;font:13px var(--sans)}
.filters input[type=search]{min-width:220px;flex:1}
.toggle{border:1px solid var(--line);background:var(--panel);color:var(--muted);border-radius:6px;padding:5px 9px;font:12px var(--sans);cursor:pointer}
.toggle.on{border-color:currentColor}
.toggle.critical.on{color:var(--crit);background:var(--crit-bg)}.toggle.high.on{color:var(--high);background:var(--high-bg)}
.toggle.medium.on{color:var(--med);background:var(--med-bg)}.toggle.low.on{color:var(--low);background:var(--low-bg)}.toggle.info.on{color:var(--info);background:var(--info-bg)}
label.chk{font-size:13px;color:var(--muted);display:flex;gap:6px;align-items:center}
.finding{background:var(--panel);border:1px solid var(--line);border-left-width:4px;border-radius:8px;padding:12px 14px;margin-bottom:8px}
.finding.critical{border-left-color:var(--crit)}.finding.high{border-left-color:var(--high)}.finding.medium{border-left-color:var(--med)}.finding.low{border-left-color:var(--low)}.finding.info{border-left-color:var(--info)}
.fhead{display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}
.fhead .t{font-weight:600;flex:1;min-width:240px;word-break:break-word}
.fmeta{color:var(--muted);font-size:12px;margin:4px 0}
.fmeta>*+*:before{content:"·";margin:0 7px;color:var(--faint)}
.fsum{margin:6px 0 0;word-break:break-word}
details{margin-top:8px}summary{cursor:pointer;color:var(--accent);font-size:13px}
.kv{display:grid;grid-template-columns:minmax(120px,180px) 1fr;gap:4px 14px;margin:10px 0;font-size:13px}
.kv dt{color:var(--muted)}.kv dd{margin:0;word-break:break-word}
pre{background:var(--code);border-radius:6px;padding:10px;overflow:auto;font:12px/1.45 var(--mono);max-height:340px;margin:8px 0;white-space:pre-wrap;word-break:break-all}
ul.reasons{margin:8px 0;padding-left:18px}ul.reasons li{margin:2px 0}
.ucard{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:16px;margin-bottom:14px}
.uhead{display:flex;gap:12px;align-items:center;flex-wrap:wrap}
.uhead .n{font:600 16px var(--sans);flex:1;word-break:break-all}
.cols{display:grid;grid-template-columns:1.25fr 1fr;gap:18px;margin-top:12px}
@media (max-width:860px){.cols{grid-template-columns:1fr}}
h3{font-size:13px;margin:0 0 8px;color:var(--muted);font-weight:600;text-transform:uppercase;letter-spacing:.05em}
.act{border-top:1px solid var(--line);padding:9px 0}.act:first-of-type{border-top:0;padding-top:0}
.act b{display:block;font-size:13px}.act p{margin:2px 0 0;font-size:13px;color:var(--muted)}
.cmd{position:relative}.cmd pre{margin:6px 0 0;padding-right:58px}
.copy{position:absolute;right:6px;top:6px;border:1px solid var(--line);background:var(--panel);color:var(--muted);border-radius:4px;font-size:11px;padding:2px 7px;cursor:pointer}
.flist div{display:grid;grid-template-columns:78px 86px 1fr;gap:8px;align-items:baseline;padding:4px 0;font-size:13px}
.flist .sev{justify-self:start}.flist .mono{white-space:nowrap}
.flist a{cursor:pointer;text-decoration:none;color:var(--ink)}.flist a:hover{text-decoration:underline}
tr.flag td{background:var(--flag)}tr.flag td:first-child{box-shadow:inset 3px 0 0 var(--high)}
.note{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--med);border-radius:8px;padding:10px 14px;margin:8px 0;font-size:13px}
.nw{white-space:nowrap}td.det{word-break:break-word;min-width:320px;color:var(--muted)}
#t-timeline td{padding:5px 10px;font-size:12.5px}
.ok{color:var(--ok)}.skip{color:var(--high)}
.empty{padding:30px;text-align:center;color:var(--muted)}
.split{display:grid;grid-template-columns:1fr 1fr;gap:14px}@media (max-width:860px){.split{grid-template-columns:1fr}}
footer{color:var(--faint);font-size:12px;padding:20px 0 40px;border-top:1px solid var(--line)}
@media (max-width:600px){.wrap{padding:0 16px}h1{font-size:20px}.kv{grid-template-columns:1fr}.theme{display:none}}
@media print{nav,.filters,.theme,.copy{display:none!important}section.tab{display:block!important;page-break-before:always}
  section.tab:first-of-type{page-break-before:auto}details{display:block}details>*{display:block}body{background:#fff}}
</style>
</head>
<body>
<header><div class="wrap">
  <button class="theme" id="theme" title="Toggle light/dark">Theme</button>
  <div class="eyebrow">Microsoft 365 · Business email compromise triage</div>
  <h1 id="title"></h1>
  <div class="sub" id="sub"></div>
  <div class="banner">Automated triage of exported logs. Findings are leads for an analyst to verify, not conclusions. All times are UTC.</div>
  <nav id="nav" role="tablist"></nav>
</div></header>
<main><div class="wrap">
  <section class="tab" id="t-overview"></section>
  <section class="tab" id="t-findings"></section>
  <section class="tab" id="t-users"></section>
  <section class="tab" id="t-timeline"></section>
  <section class="tab" id="t-ips"></section>
  <section class="tab" id="t-coverage"></section>
</div></main>
<footer><div class="wrap" id="foot"></div></footer>
<script type="application/json" id="data">__DATA__</script>
<script>
(function(){
"use strict";
const D = JSON.parse(document.getElementById('data').textContent);
const M = D.meta, SEV = ['critical','high','medium','low','info'];
const FBY = Object.fromEntries(D.findings.map(f=>[f.id,f]));
function el(tag, attrs){
  const n = document.createElement(tag);
  if (attrs) for (const [k,v] of Object.entries(attrs)){
    if (v===null||v===undefined||v===false) continue;
    if (k==='class') n.className=v; else if (k==='text') n.textContent=v;
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v); else n.setAttribute(k, v===true?'':v);
  }
  for (let i=2;i<arguments.length;i++){ const kids=[].concat(arguments[i]);
    for (const k of kids){ if (k===null||k===undefined||k===false) continue; n.append(k instanceof Node?k:document.createTextNode(String(k))); } }
  return n;
}
const fmt = t => t ? t.replace('T',' ').replace('Z','') : '';
const sev = s => el('span',{class:'sev '+s,text:s});
const vclass = v => v==='Likely compromised'?'v-likely':v==='Suspicious'?'v-susp':'v-review';
const verdict = v => el('span',{class:'verdict '+vclass(v),text:v});
const ipchip = ip => { if(!ip) return null; const r = IPS[ip]; return el('span',{class:'chip ip'+(r&&r.flags.length?' flag':''),title:r&&r.flags.length?r.flags.join('; '):'',text:ip}); };
const IPS = Object.fromEntries(D.ips.map(r=>[r.ip,r]));
function pretty(v){ return typeof v==='string'? v : JSON.stringify(v,null,2); }
function copyBtn(text){ return el('button',{class:'copy',onclick:e=>{ const b=e.currentTarget;
  const done=()=>{b.textContent='Copied';setTimeout(()=>b.textContent='Copy',1200)};
  if(navigator.clipboard&&window.isSecureContext){navigator.clipboard.writeText(text).then(done,()=>fallback())}else fallback();
  function fallback(){const t=el('textarea');t.value=text;document.body.append(t);t.select();try{document.execCommand('copy');done()}catch(_){}t.remove()} }},'Copy'); }

// header
document.getElementById('title').textContent = M.case || 'M365 BEC triage report';
const sub = document.getElementById('sub');
const range = (M.ual_range.length? M.ual_range : M.signin_range);
[ 'Generated '+fmt(M.generated)+' UTC',
  range.length? 'Data '+fmt(range[0]).slice(0,10)+' → '+fmt(range[1]).slice(0,10) : '',
  (M.counts.ual+M.counts.signins).toLocaleString()+' records',
  M.tool+' '+M.version ].filter(Boolean).forEach(s=>sub.append(el('span',null,s)));
document.getElementById('foot').textContent = M.tool+' '+M.version+' · home countries '+M.home_countries.join(', ')+
  ' · tenant domains '+(M.tenant_domains.join(', ')||'(none)')+' · correlation window '+M.window_hours+' h · run time '+M.runtime_s+' s';

// tabs
const TABS = [['overview','Overview'],['findings','Findings',D.findings.length],['users','Accounts',D.users.length],
  ['timeline','Timeline',D.timeline.length],['ips','IP addresses',D.ips.length],['coverage','Coverage']];
const nav = document.getElementById('nav');
function show(id){ for (const [t] of TABS){ document.getElementById('t-'+t).classList.toggle('on',t===id);
  nav.querySelector('[data-t="'+t+'"]').setAttribute('aria-selected', t===id); }
  try{ history.replaceState(null,'','#'+id) }catch(_){}
  window.scrollTo(0,0); }
for (const [t,label,n] of TABS) nav.append(el('button',{role:'tab','data-t':t,onclick:()=>show(t)},label, n!==undefined? el('span',{class:'n',text:n.toLocaleString()}):null));

// overview
(function(){
  const s = document.getElementById('t-overview'), c = M.counts;
  const k = (v,l,alert)=>el('div',{class:'kpi'+(alert&&v?' alert':'')},el('div',{class:'v',text:v.toLocaleString()}),el('div',{class:'l',text:l}));
  s.append(el('div',{class:'kpis'}, k(c.likely,'likely compromised accounts',1), k(c.suspicious,'suspicious accounts'),
    k(c.severity.critical+c.severity.high,'critical + high findings',1), k(c.flagged_ips,'flagged IP addresses'),
    k(c.ual+c.signins,'records analysed')));
  s.append(el('h2',null,'Accounts with indicators'));
  if (!D.users.length){ s.append(el('div',{class:'card empty'},'No account-level indicators.')); }
  else {
    const tb = el('tbody');
    for (const u of D.users){
      const r = el('tr',{class:'clickable',onclick:()=>{show('users');const t=document.getElementById('u-'+u.user);if(t)t.scrollIntoView();}},
        el('td',{class:'mono'},u.user),
        el('td',null,verdict(u.verdict)),
        el('td',{class:'mono'},String(u.score), el('span',{class:'bar'},el('i',{style:'width:'+u.score+'%'}))),
        el('td',{class:'mono muted'}, u.first? fmt(u.first).slice(0,16)+' → '+fmt(u.last).slice(0,16) : '—'),
        el('td',null,u.top));
      tb.append(r);
    }
    s.append(el('div',{class:'card tscroll'},el('table',null,el('thead',null,el('tr',null,
      el('th',null,'Account'),el('th',null,'Verdict'),el('th',null,'Score'),el('th',null,'Suspicious window (UTC)'),el('th',null,'Strongest indicator'))),tb)));
  }
  const top = D.findings.filter(f=>f.severity==='critical'||f.severity==='high');
  s.append(el('h2',null,'Critical and high findings, in order'));
  if(!top.length) s.append(el('div',{class:'card empty'},'None.'));
  else { const tb=el('tbody'); for(const f of top) tb.append(el('tr',{class:'clickable',onclick:()=>openFinding(f.id)},
      el('td',{class:'mono muted'},fmt(f.ts).slice(0,16)),el('td',null,sev(f.severity)),el('td',null,f.title),el('td',{class:'mono'},f.user||'(multiple)')));
    s.append(el('div',{class:'card tscroll'},el('table',null,el('thead',null,el('tr',null,el('th',null,'Time (UTC)'),el('th',null,'Severity'),el('th',null,'Finding'),el('th',null,'Account'))),tb))); }
  if (D.coverage.notes.length){ s.append(el('h2',null,'Before you rely on this'));
    for (const n of D.coverage.notes) s.append(el('div',{class:'note'},n)); }
})();

// findings
const fstate = {sev:new Set(SEV), user:'', rule:'', q:''};
function findingCard(f){
  const d = el('details');
  d.append(el('summary',null,'Details and evidence'));
  if (f.reasons.length) d.append(el('ul',{class:'reasons'}, f.reasons.map(r=>el('li',null,r))));
  const kv = el('dl',{class:'kv'});
  kv.append(el('dt',null,'Rule'),el('dd',null,f.rule+' — '+f.rule_name));
  if (f.mitre) kv.append(el('dt',null,'ATT&CK'),el('dd',{class:'mono'},f.mitre));
  for (const [k,v] of Object.entries(f.evidence||{})){
    kv.append(el('dt',null,k), el('dd',null, (typeof v==='object'&&v!==null)? el('pre',null,pretty(v)) : String(v)));
  }
  d.append(kv);
  if (f.eids.length) d.append(el('button',{class:'toggle',onclick:()=>{tstate.q=f.id;tstate.user='';tstate.flag=false;syncTimeline();show('timeline');}},'Show '+f.eids.length+' event(s) in timeline'));
  if (f.raw) d.append(el('pre',null,JSON.stringify(f.raw,null,2)));
  return el('div',{class:'finding '+f.severity,id:'f-'+f.id},
    el('div',{class:'fhead'}, sev(f.severity), el('span',{class:'t',text:f.title}), el('span',{class:'mono faint',text:f.id})),
    el('div',{class:'fmeta'}, el('span',{class:'mono'},fmt(f.ts)), el('span',null,f.user||'(multiple accounts)'), f.ip? el('span',null,ipchip(f.ip)):null, el('span',{class:'mono'},f.rule)),
    el('p',{class:'fsum'},f.summary), d);
}
(function(){
  const s = document.getElementById('t-findings');
  const bar = el('div',{class:'filters'});
  for (const v of SEV){ const b = el('button',{class:'toggle on '+v,onclick:()=>{fstate.sev.has(v)?fstate.sev.delete(v):fstate.sev.add(v); b.classList.toggle('on'); draw();}},
    v+' '+D.findings.filter(f=>f.severity===v).length); bar.append(b); }
  const us = el('select',{onchange:e=>{fstate.user=e.target.value;draw()}}, el('option',{value:''},'All accounts'),
    [...new Set(D.findings.map(f=>f.user).filter(Boolean))].sort().map(u=>el('option',{value:u},u)));
  const rs = el('select',{onchange:e=>{fstate.rule=e.target.value;draw()}}, el('option',{value:''},'All rules'),
    [...new Set(D.findings.map(f=>f.rule))].sort().map(r=>el('option',{value:r},r)));
  const q = el('input',{type:'search',placeholder:'Search findings…',oninput:e=>{fstate.q=e.target.value.toLowerCase();draw()}});
  bar.append(us,rs,q); s.append(bar);
  const list = el('div'); s.append(list);
  function draw(){
    list.replaceChildren();
    const fs = D.findings.filter(f=>fstate.sev.has(f.severity)&&(!fstate.user||f.user===fstate.user)&&(!fstate.rule||f.rule===fstate.rule)&&
      (!fstate.q||JSON.stringify([f.title,f.summary,f.user,f.ip,f.id,f.reasons,f.evidence]).toLowerCase().includes(fstate.q)));
    if(!fs.length){ list.append(el('div',{class:'card empty'},'No findings match.')); return; }
    fs.slice().sort((a,b)=>SEV.indexOf(a.severity)-SEV.indexOf(b.severity)||a.ts.localeCompare(b.ts)).forEach(f=>list.append(findingCard(f)));
  }
  draw();
  window.__drawFindings = draw;
})();
function openFinding(id){ fstate.sev=new Set(SEV); fstate.user='';fstate.rule='';fstate.q='';
  document.querySelectorAll('#t-findings .toggle').forEach(b=>b.classList.add('on'));
  document.querySelectorAll('#t-findings select').forEach(s=>s.value=''); document.querySelector('#t-findings input').value='';
  window.__drawFindings(); show('findings'); const c=document.getElementById('f-'+id);
  if(c){ c.scrollIntoView({block:'center'}); c.querySelector('details').open=true; } }

// accounts
(function(){
  const s = document.getElementById('t-users');
  if(!D.users.length){ s.append(el('div',{class:'card empty'},'No account-level indicators.')); return; }
  for (const u of D.users){
    const acts = el('div');
    if(!u.actions.length) acts.append(el('p',{class:'muted'},'No specific actions suggested.'));
    for (const a of u.actions){
      acts.append(el('div',{class:'act'}, el('b',null,a.title), el('p',null,a.text),
        a.cmd? el('div',{class:'cmd'}, el('pre',null,a.cmd), copyBtn(a.cmd)) : null));
    }
    const fl = el('div',{class:'flist'});
    for (const id of u.findings){ const f = FBY[id];
      fl.append(el('div',null, sev(f.severity), el('span',{class:'mono faint'},fmt(f.ts).slice(5,16)), el('a',{onclick:()=>openFinding(id)},f.title))); }
    const prof = el('dl',{class:'kv'});
    for (const [k,v] of Object.entries(u.profile)) prof.append(el('dt',null,k), el('dd',{class:'mono'}, Array.isArray(v)? v.join(', ')||'—' : (typeof v==='object'? Object.entries(v).map(([a,b])=>a+' '+b).join(', ')||'—' : String(v))));
    s.append(el('div',{class:'ucard',id:'u-'+u.user},
      el('div',{class:'uhead'}, el('span',{class:'n'},u.user), verdict(u.verdict), el('span',{class:'mono muted'},'score '+u.score+'/100'),
        el('button',{class:'toggle',onclick:()=>{tstate.user=u.user;tstate.q='';tstate.flag=true;syncTimeline();show('timeline');}},'Flagged timeline')),
      u.first? el('div',{class:'fmeta'}, el('span',null,'Suspicious activity '+fmt(u.first)+' → '+fmt(u.last)+' UTC')) : null,
      el('div',{class:'cols'},
        el('div',null, el('h3',null,'Suggested response'), acts),
        el('div',null, el('h3',null,'Findings'), fl, el('h3',{style:'margin-top:16px'},'Sign-in profile'), prof))));
  }
})();

// timeline
const tstate = {user:'',src:'',flag:false,q:''};
let syncTimeline = ()=>{};
(function(){
  const s = document.getElementById('t-timeline');
  const bar = el('div',{class:'filters'});
  const users = [...new Set(D.timeline.map(r=>r[2]).filter(Boolean))].sort();
  const us = el('select',{onchange:e=>{tstate.user=e.target.value;draw()}}, el('option',{value:''},'All accounts'), users.map(u=>el('option',{value:u},u)));
  const ss = el('select',{onchange:e=>{tstate.src=e.target.value;draw()}}, el('option',{value:''},'Audit log + sign-ins'), el('option',{value:'UAL'},'Audit log only'), el('option',{value:'Sign-in'},'Sign-ins only'));
  const fc = el('input',{type:'checkbox',onchange:e=>{tstate.flag=e.target.checked;draw()}});
  const q = el('input',{type:'search',placeholder:'Filter: IP, operation, finding ID, text…',oninput:e=>{tstate.q=e.target.value.toLowerCase();draw()}});
  bar.append(us,ss,el('label',{class:'chk'},fc,'Flagged only'),q); s.append(bar);
  const info = el('div',{class:'muted',style:'font-size:12px;margin:-4px 0 8px'});
  const tb = el('tbody');
  s.append(info, el('div',{class:'card tscroll'}, el('table',null, el('thead',null, el('tr',null, el('th',null,'Time (UTC)'),el('th',null,'Source'),
    el('th',null,'Account'),el('th',null,'Operation'),el('th',null,'IP'),el('th',null,'CC'),el('th',null,'Detail'),el('th',null,'Findings'))), tb)));
  const LIMIT = 1500;
  function draw(){
    const rows = D.timeline.filter(r=>(!tstate.user||r[2]===tstate.user)&&(!tstate.src||r[1]===tstate.src)&&(!tstate.flag||r[7])&&
      (!tstate.q||(r.slice(0,7).join(' ')+' '+r[8].join(' ')).toLowerCase().includes(tstate.q)));
    tb.replaceChildren();
    for (const r of rows.slice(0,LIMIT)){
      tb.append(el('tr',{class:r[7]?'flag':''}, el('td',{class:'mono nw'},fmt(r[0])), el('td',{class:'muted nw'},r[1]),
        el('td',{class:'mono'},r[2]), el('td',{class:'nw'},r[3]), el('td',null,ipchip(r[4])), el('td',{class:'mono'},r[5]),
        el('td',{class:'det'},r[6]),
        el('td',null, r[8].map(id=>el('a',{class:'chip',href:'#',onclick:e=>{e.preventDefault();openFinding(id)}},id)))));
    }
    info.textContent = rows.length.toLocaleString()+' event(s)'+(rows.length>LIMIT?' — showing the first '+LIMIT+'; narrow the filter or use timeline.csv':'');
  }
  syncTimeline = ()=>{ us.value=tstate.user; ss.value=tstate.src; fc.checked=tstate.flag; q.value=tstate.q; draw(); };
  draw();
})();

// IPs
(function(){
  const s = document.getElementById('t-ips');
  const tb = el('tbody');
  for (const r of D.ips){
    tb.append(el('tr',{class:r.flags.length?'flag':''}, el('td',{class:'mono'},r.ip+(r.ioc?' (IOC)':'')),
      el('td',null, r.flags.length? r.flags.map(f=>el('span',{class:'chip flag'},f)) : el('span',{class:'faint'},'—')),
      el('td',null,[r.city,r.country].filter(Boolean).join(', ')),
      el('td',{class:'mono'}, r.asn? 'AS'+r.asn+(r.provider?' '+r.provider:'') : ''),
      el('td',{class:'mono',style:'max-width:260px;word-break:break-all'}, r.users.slice(0,6).join(', ')+(r.users.length>6?' +'+(r.users.length-6):'')),
      el('td',{class:'mono'},String(r.ok)), el('td',{class:'mono'},String(r.fail)), el('td',{class:'mono'},String(r.ual)),
      el('td',{class:'mono muted',style:'white-space:nowrap'},fmt(r.first).slice(0,16)+' → '+fmt(r.last).slice(0,16)),
      el('td',null, el('button',{class:'toggle',onclick:()=>{tstate.user='';tstate.flag=false;tstate.q=r.ip;syncTimeline();show('timeline');}},'Events'))));
  }
  s.append(el('div',{class:'card tscroll'}, el('table',null, el('thead',null, el('tr',null, el('th',null,'IP'),el('th',null,'Why flagged'),
    el('th',null,'Location'),el('th',null,'Network'),el('th',null,'Accounts'),el('th',null,'Sign-in OK'),el('th',null,'Failed'),el('th',null,'Audit events'),el('th',null,'Seen (UTC)'),el('th',null,''))), tb)));
})();

// coverage
(function(){
  const s = document.getElementById('t-coverage'), C = D.coverage;
  s.append(el('h2',null,'What the data can and cannot show'));
  if (!C.notes.length) s.append(el('p',{class:'muted'},'No coverage gaps detected.'));
  for (const n of C.notes) s.append(el('div',{class:'note'},n));
  for (const w of C.warnings) s.append(el('div',{class:'note'},'Input warning: '+w));
  s.append(el('h2',null,'Input files'));
  const ti = el('tbody');
  for (const f of C.inputs) ti.append(el('tr',null, el('td',{class:'mono'},f.file), el('td',null,f.kind),
    el('td',{class:'mono'},f.records.toLocaleString()), el('td',{class:'mono'},String(f.errors)), el('td',{class:'mono',style:'word-break:break-all'},f.sha256)));
  s.append(el('div',{class:'card tscroll'}, el('table',null, el('thead',null, el('tr',null, el('th',null,'File'),el('th',null,'Detected as'),
    el('th',null,'Records'),el('th',null,'Parse errors'),el('th',null,'SHA-256'))), ti)));
  s.append(el('h2',null,'Detections'));
  const tr = el('tbody');
  for (const r of C.rules) tr.append(el('tr',null, el('td',{class:'mono'},r.rule), el('td',null,r.name), el('td',{class:'mono muted'},r.mitre),
    el('td',{class:r.status==='ran'?'ok':'skip'}, r.status+(r.note?' — '+r.note:'')), el('td',{class:'mono'},String(r.hits))));
  s.append(el('div',{class:'card tscroll'}, el('table',null, el('thead',null, el('tr',null, el('th',null,'Rule'),el('th',null,'Detects'),
    el('th',null,'ATT&CK'),el('th',null,'Status'),el('th',null,'Hits'))), tr)));
  s.append(el('h2',null,'Audit operations present (top 40)'));
  s.append(el('div',{class:'card',style:'padding:12px'}, C.operations.map(([o,n])=>el('span',{class:'chip'},o+' '+n.toLocaleString()))));
})();

// theme
const root = document.documentElement;
try{ const t = localStorage.getItem('bec-theme'); if(t) root.dataset.theme=t; }catch(_){}
document.getElementById('theme').onclick = ()=>{ const dark = root.dataset.theme? root.dataset.theme==='dark' : matchMedia('(prefers-color-scheme: dark)').matches;
  root.dataset.theme = dark? 'light':'dark'; try{ localStorage.setItem('bec-theme', root.dataset.theme) }catch(_){} };

const start = (location.hash||'').slice(1);
show(TABS.some(t=>t[0]===start)? start : 'overview');
})();
</script>
</body>
</html>
"""

if __name__ == "__main__":
    sys.exit(main())
