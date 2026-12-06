#!/usr/bin/env python3
"""Generate the synthetic sample dataset shipped with bec-triage.

Everything here is fictional: the tenant (harborline.example), the people,
the vendors and every IP address (RFC 5737 documentation ranges). Locations
and ASNs are attached to those addresses purely to drive the scenario.

Scenario, Nov 2026 (all times UTC):
  * Dana Whitfield (AP manager) is phished through an adversary-in-the-middle
    page on Nov 18. The attacker replays her session from a second IP, consents
    to a mail-sync app, hides vendor mail with inbox rules, searches for
    payment terms, registers their own MFA method, sets external forwarding,
    sends "updated remittance details" mail and deletes the sent copies.
    IT resets her password and removes one rule on the evening of Nov 19.
  * Marcus Reyes (CFO) gets an MFA-fatigue burst on Nov 21 and declines it.
  * A password spray on Nov 22 hits a scanner service account over SMTP AUTH.
  * Priya Nair travels to Toronto (benign) and makes an Archive rule (benign).
  * Jon Okafor and the IT admin do ordinary things that should stay quiet.

Writes the files in the folder layout and formats Microsoft-Extractor-Suite produces, so the samples exercise that input path (see docs/input-formats.md).

Run:  python3 make_samples.py      (writes next to this file)
"""
import csv
import datetime as dt
import json
import random
import uuid
from pathlib import Path

R = random.Random(20261118)
OUT = Path(__file__).resolve().parent
TENANT = "harborline.example"
UTC = dt.timezone.utc


def uid():
    return str(uuid.UUID(int=R.getrandbits(128), version=4))


ORG_ID = uid()


def T(s):
    return dt.datetime.fromisoformat(s).replace(tzinfo=UTC)


def upn(u):
    return u if "@" in u else f"{u}@{TENANT}"


UA_EDGE_WIN = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
               "Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0")
UA_CHROME_MAC = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) "
                 "Chrome/131.0.0.0 Safari/537.36")
UA_CHROME_LINUX = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
                   "Chrome/131.0.0.0 Safari/537.36")
UA_OUTLOOK = "Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.18129; Pro)"

LOC = {
    "office":      dict(ip="198.51.100.10", city="Indianapolis", state="Indiana", cc="US", lat=39.7684, lon=-86.1581, asn=7018),
    "dana_home":   dict(ip="198.51.100.44", city="Indianapolis", state="Indiana", cc="US", lat=39.7910, lon=-86.1480, asn=7922),
    "marcus_home": dict(ip="198.51.100.61", city="Carmel", state="Indiana", cc="US", lat=39.9784, lon=-86.1180, asn=7922),
    "priya_home":  dict(ip="198.51.100.73", city="Fishers", state="Indiana", cc="US", lat=39.9568, lon=-86.0134, asn=7922),
    "jon_home":    dict(ip="198.51.100.88", city="Greenwood", state="Indiana", cc="US", lat=39.6137, lon=-86.1067, asn=7018),
    "toronto":     dict(ip="198.51.100.200", city="Toronto", state="Ontario", cc="CA", lat=43.6532, lon=-79.3832, asn=812),
    # attacker infrastructure
    "aitm_proxy":  dict(ip="192.0.2.150", city="Amsterdam", state="North Holland", cc="NL", lat=52.3676, lon=4.9041, asn=14061),
    "replay":      dict(ip="192.0.2.201", city="Lagos", state="Lagos", cc="NG", lat=6.5244, lon=3.3792, asn=9009),
    "fatigue":     dict(ip="192.0.2.88", city="Bucharest", state="Bucuresti", cc="RO", lat=44.4268, lon=26.1025, asn=51167),
    "spray":       dict(ip="203.0.113.77", city="Roubaix", state="Hauts-de-France", cc="FR", lat=50.6942, lon=3.1746, asn=16276),
}

USERS = {
    "dana.whitfield": dict(name="Dana Whitfield", home="dana_home", os="Windows10", browser="Edge 131.0.0", ua=UA_EDGE_WIN),
    "marcus.reyes":   dict(name="Marcus Reyes", home="marcus_home", os="MacOs", browser="Chrome 131.0.0", ua=UA_CHROME_MAC),
    "priya.nair":     dict(name="Priya Nair", home="priya_home", os="Windows10", browser="Edge 131.0.0", ua=UA_EDGE_WIN),
    "jon.okafor":     dict(name="Jon Okafor", home="jon_home", os="Windows10", browser="Chrome 131.0.0", ua=UA_EDGE_WIN),
    "it.admin":       dict(name="Harborline IT Admin", home=None, os="Windows10", browser="Edge 131.0.0", ua=UA_EDGE_WIN),
    "svc.scanner":    dict(name="Scanner Service", home=None, os="", browser="", ua="", legacy=True),
}
for u in USERS.values():
    u["device"] = uid()
    u["id"] = uid()

SIGNINS_I, SIGNINS_N, UAL = [], [], []

APPS = {
    "Office 365 Exchange Online": "00000002-0000-0ff1-ce00-000000000000",
    "OfficeHome": "4765445b-32c6-49b0-83e6-1d93765276ca",
    "Microsoft Teams": "1fec8e78-bce4-4aaf-ab1b-5451cc387264",
    "Office 365 SharePoint Online": "00000003-0000-0ff1-ce00-000000000000",
    "Microsoft Graph": "00000003-0000-0000-c000-000000000000",
    "Microsoft Office": "d3590ed6-52b3-4102-aeff-aad2292ab01c",
    "PERFECTDATA SOFTWARE": "ff8d92dc-3d82-41d6-bcbd-b9174d163620",
}


def signin(ts, user, loc, app="Office 365 Exchange Online", resource=None, interactive=True,
           code=0, reason=None, session=None, device=True, ua=None, os=None, browser=None,
           client="Browser", risk="none", risk_events=(), authreq="singleFactorAuthentication",
           details=None, ca="success"):
    u = USERS.get(user, {})
    L = LOC[loc]
    rec = {
        "id": uid(),
        "createdDateTime": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "userDisplayName": u.get("name", user.split("@")[0]),
        "userPrincipalName": upn(user),
        "userId": u.get("id", uid()),
        "appId": APPS.get(app, uid()),
        "appDisplayName": app,
        "ipAddress": L["ip"],
        "clientAppUsed": client,
        "userAgent": u.get("ua", "") if ua is None else ua,
        "correlationId": uid(),
        "conditionalAccessStatus": ca,
        "isInteractive": interactive,
        "riskDetail": "none",
        "riskLevelAggregated": risk,
        "riskLevelDuringSignIn": risk,
        "riskState": "atRisk" if risk not in ("none", "low") else "none",
        "riskEventTypes_v2": list(risk_events),
        "resourceDisplayName": resource or app,
        "status": {"errorCode": code, "failureReason": reason or ("Other." if code == 0 else "Unknown"),
                   "additionalDetails": None},
        "deviceDetail": {
            "deviceId": u.get("device", "") if device else "",
            "displayName": (u.get("name", "").split(" ")[0].upper() + "-LT") if device and u.get("os") else "",
            "operatingSystem": u.get("os", "") if os is None else os,
            "browser": u.get("browser", "") if browser is None else browser,
            "isCompliant": bool(device and u.get("os")),
            "isManaged": bool(device and u.get("os")),
            "trustType": "Azure AD joined" if device and u.get("os") else "",
        },
        "location": {"city": L["city"], "state": L["state"], "countryOrRegion": L["cc"],
                     "geoCoordinates": {"latitude": L["lat"], "longitude": L["lon"], "altitude": None}},
        "autonomousSystemNumber": L["asn"],
        "authenticationRequirement": authreq,
        "authenticationDetails": details or [
            {"authenticationMethod": "Previously satisfied" if code == 0 else "Password",
             "succeeded": code == 0,
             "authenticationStepResultDetail": "First factor requirement satisfied by claim in the token"
             if code == 0 else (reason or "")}],
        "sessionId": session or "",
    }
    (SIGNINS_I if interactive else SIGNINS_N).append(rec)
    return rec


RT = {  # RecordType number -> name, as Purview exports print them
    1: "ExchangeAdmin", 2: "ExchangeItem", 3: "ExchangeItemGroup", 6: "SharePointFileOperation",
    8: "AzureActiveDirectory", 14: "SharePointSharingOperation", 50: "ExchangeItemAggregated",
    132: "ExchangeSearch",
}


def ual(ts, op, user, workload, rt, ip=None, port=False, **extra):
    ad = {
        "CreationTime": ts.strftime("%Y-%m-%dT%H:%M:%S"),
        "Id": uid(),
        "Operation": op,
        "OrganizationId": ORG_ID,
        "RecordType": rt,
        "ResultStatus": extra.pop("ResultStatus", "Succeeded"),
        "UserKey": USERS.get(user.split("@")[0], {}).get("id", uid()),
        "UserType": extra.pop("UserType", 0),
        "Version": 1,
        "Workload": workload,
        "UserId": upn(user),
    }
    if ip:
        ad["ClientIP"] = f"{ip}:{R.randint(1025, 65000)}" if port else ip
    ad.update(extra)
    UAL.append(ad)
    return ad


def params(**kw):
    return [{"Name": k, "Value": v} for k, v in kw.items()]


def jitter(base, lo_min, hi_min):
    return base + dt.timedelta(minutes=R.uniform(lo_min, hi_min))


# ---------------------------------------------------------------- baseline
FOLDERS = ["\\Inbox", "\\Inbox\\Vendors", "\\Sent Items", "\\Archive", "\\Inbox\\Projects"]
SUBJECTS = ["Weekly AP aging", "PO 4471 approval", "Freight schedule update", "Team lunch Friday",
            "Q4 accrual review", "Carrier rate sheet", "Re: Dock 3 delays", "Vendor onboarding checklist"]
FILES = ["AP_Aging_Nov.xlsx", "Carrier_Rates_2026.xlsx", "Q4_Close_Plan.docx", "Vendor_Master.xlsx"]

start = dt.date(2026, 11, 1)
for d in range(24):
    day = start + dt.timedelta(days=d)
    weekday = day.weekday() < 5
    for user, u in USERS.items():
        if user == "svc.scanner":
            if weekday:  # scan-to-email over SMTP AUTH from the office copier
                for _ in range(R.randint(2, 5)):
                    ts = T(f"{day}T13:00:00") + dt.timedelta(minutes=R.uniform(0, 540))
                    signin(ts, user, "office", app="Office 365 Exchange Online", client="Authenticated SMTP",
                           ua="", device=False, os="", browser="", ca="notApplied")
            continue
        if not weekday and R.random() < 0.6:
            continue
        travelling = user == "priya.nair" and dt.date(2026, 11, 9) <= day <= dt.date(2026, 11, 12)
        loc_day = "toronto" if travelling else "office"
        sess = uid()
        t0 = T(f"{day}T13:00:00") + dt.timedelta(minutes=R.uniform(0, 75))
        signin(t0, user, loc_day, app="OfficeHome", session=sess,
               authreq="multiFactorAuthentication",
               details=[{"authenticationMethod": "Password", "succeeded": True,
                         "authenticationStepResultDetail": "Correct password"},
                        {"authenticationMethod": "Mobile app notification", "succeeded": True,
                         "authenticationStepResultDetail": "MFA successfully completed"}]
               if R.random() < 0.3 or travelling else None)
        for _ in range(R.randint(5, 10)):
            ts = t0 + dt.timedelta(minutes=R.uniform(5, 540))
            signin(ts, user, loc_day, app=R.choice(["Office 365 Exchange Online", "Microsoft Teams",
                                                   "Office 365 SharePoint Online"]),
                   interactive=False, session=sess, client="Mobile Apps and Desktop clients", ua=UA_OUTLOOK)
        if u["home"] and not travelling and R.random() < 0.5:
            ts = T(f"{day}T23:30:00") + dt.timedelta(minutes=R.uniform(0, 120))
            signin(ts, user, u["home"], app="Office 365 Exchange Online", interactive=False, session=sess,
                   client="Mobile Apps and Desktop clients", ua=UA_OUTLOOK)
        ip = LOC[loc_day]["ip"]
        for _ in range(R.randint(3, 6)):
            ts = t0 + dt.timedelta(minutes=R.uniform(2, 540))
            n = R.randint(4, 35)
            ual(ts, "MailItemsAccessed", user, "Exchange", 50, ip=ip,
                ClientIPAddress=ip, ClientInfoString="Client=MSExchangeRPC", MailboxOwnerUPN=upn(user),
                OperationCount=n, OperationProperties=params(MailAccessType=R.choice(["Bind", "Sync"]),
                                                             IsThrottled="False"),
                Folders=[{"Path": R.choice(FOLDERS), "FolderItems": []}], SessionId=sess)
        for _ in range(R.randint(1, 5)):
            ts = t0 + dt.timedelta(minutes=R.uniform(2, 540))
            ual(ts, "Send", user, "Exchange", 2, ip=ip, ClientIPAddress=ip, ClientInfoString="Client=MSExchangeRPC",
                MailboxOwnerUPN=upn(user), Item={"Subject": R.choice(SUBJECTS), "ParentFolder": {"Path": "\\Sent Items"},
                                                  "InternetMessageId": f"<{uid()}@{TENANT}>"})
        for _ in range(R.randint(1, 4)):
            ts = t0 + dt.timedelta(minutes=R.uniform(2, 540))
            f = R.choice(FILES)
            ual(ts, "FileAccessed", user, "SharePoint", 6, ip=ip, ObjectId=f"https://harborline.sharepoint.example/sites/Finance/Shared Documents/{f}",
                SourceFileName=f, UserAgent=u["ua"])
        if R.random() < 0.6:
            ts = t0 + dt.timedelta(minutes=R.uniform(2, 540))
            k = R.randint(1, 4)
            ual(ts, "MoveToDeletedItems", user, "Exchange", 3, ip=ip, ClientIPAddress=ip,
                ClientInfoString="Client=MSExchangeRPC", MailboxOwnerUPN=upn(user),
                AffectedItems=[{"Subject": R.choice(SUBJECTS), "ParentFolder": {"Path": "\\Inbox"}} for _ in range(k)])

# ------------------------------------------------- benign admin & user changes
ual(T("2026-11-05T15:12:40"), "New-InboxRule", "jon.okafor", "Exchange", 1, ip=LOC["office"]["ip"], port=True,
    ObjectId=f"{TENANT}/Users/Jon Okafor\\Newsletters",
    Parameters=params(Name="Newsletters", From="news@industryweekly.example", MoveToFolder="Newsletters",
                      StopProcessingRules="False", AlwaysDeleteOutlookRulesBlob="False", Force="False"))
ual(T("2026-11-10T19:44:02"), "New-InboxRule", "priya.nair", "Exchange", 1, ip=LOC["toronto"]["ip"], port=True,
    ObjectId=f"{TENANT}/Users/Priya Nair\\Travel confirmations",
    Parameters=params(Name="Travel confirmations", From="noreply@travelportal.example", MoveToFolder="Archive",
                      StopProcessingRules="False"))
ual(T("2026-11-12T16:03:10"), "Add-MailboxPermission", "it.admin", "Exchange", 1, ip=LOC["office"]["ip"], port=True,
    ObjectId="ap-shared", Parameters=params(Identity=f"ap-shared@{TENANT}", User=f"jon.okafor@{TENANT}",
                                            AccessRights="FullAccess", InheritanceType="All"))

# -------------------------------------------------------------- Dana: AiTM BEC
D = "dana.whitfield"
att_sess = uid()
MFA_OK = [{"authenticationMethod": "Password", "succeeded": True, "authenticationStepResultDetail": "Correct password"},
          {"authenticationMethod": "Mobile app notification", "succeeded": True,
           "authenticationStepResultDetail": "MFA successfully completed"}]
# 1. victim completes sign-in through the AiTM proxy (proxy IP is what Entra sees)
signin(T("2026-11-18T14:02:11"), D, "aitm_proxy", app="OfficeHome", session=att_sess, device=False,
       os="Windows10", browser="Edge 131.0.0", risk="medium", risk_events=["unfamiliarFeatures"],
       authreq="multiFactorAuthentication", details=MFA_OK)
# 2. stolen session cookie replayed from a second host
signin(T("2026-11-18T14:19:40"), D, "replay", app="OfficeHome", interactive=False, session=att_sess,
       device=False, ua=UA_CHROME_LINUX, os="Linux", browser="Chrome 131.0.0", risk="high",
       risk_events=["anomalousToken"])
for i in range(14):
    ts = T("2026-11-18T14:20:00") + dt.timedelta(minutes=R.uniform(0, 110))
    signin(ts, D, "replay", app=R.choice(["Office 365 Exchange Online", "Microsoft Graph", "Office 365 SharePoint Online"]),
           interactive=False, session=att_sess, device=False, ua=UA_CHROME_LINUX, os="Linux", browser="Chrome 131.0.0")
# 3. OAuth consent to a mail-sync app (directory audit records carry no client IP)
sp_id = uid()
ual(T("2026-11-18T14:31:05"), "Consent to application.", D, "AzureActiveDirectory", 8,
    ObjectId=sp_id,
    ModifiedProperties=[
        {"Name": "ConsentContext.IsAdminConsent", "NewValue": "False", "OldValue": ""},
        {"Name": "ConsentContext.IsAppOnly", "NewValue": "False", "OldValue": ""},
        {"Name": "ConsentContext.OnBehalfOfAll", "NewValue": "False", "OldValue": ""},
        {"Name": "ConsentAction.Permissions", "OldValue": "",
         "NewValue": f"[] => [[Id: {uid()}, ClientId: {sp_id}, PrincipalId: {USERS[D]['id']}, ResourceId: {uid()}, "
                     f"ConsentType: Principal, Scope:  Mail.ReadWrite EWS.AccessAsUser.All offline_access User.Read, "
                     f"CreatedDateTime: , LastModifiedDateTime ]]; "}],
    Target=[{"ID": f"ServicePrincipal_{sp_id}", "Type": 2}, {"ID": sp_id, "Type": 2},
            {"ID": "ServicePrincipal", "Type": 2}, {"ID": "PERFECTDATA SOFTWARE", "Type": 1},
            {"ID": APPS["PERFECTDATA SOFTWARE"], "Type": 2}],
    Actor=[{"ID": upn(D), "Type": 5}, {"ID": USERS[D]["id"], "Type": 3}])
signin(T("2026-11-18T14:33:20"), D, "replay", app="PERFECTDATA SOFTWARE", resource="Office 365 Exchange Online",
       interactive=False, session=att_sess, device=False, ua="Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)",
       os="Windows 7", browser="IE 8.0", client="Mobile Apps and Desktop clients")
# 4. inbox rules hiding finance mail and vendor replies
RIP = LOC["replay"]["ip"]
ual(T("2026-11-18T14:38:47"), "New-InboxRule", D, "Exchange", 1, ip=RIP, port=True,
    ObjectId=f"{TENANT}/Users/Dana Whitfield\\.", SessionId=att_sess,
    Parameters=params(AlwaysDeleteOutlookRulesBlob="False", Force="False", Name=".",
                      SubjectOrBodyContainsWords="invoice;payment;wire;remittance;bank details;ACH",
                      MoveToFolder="RSS Subscriptions", MarkAsRead="True", StopProcessingRules="True"))
ual(T("2026-11-18T14:41:12"), "UpdateInboxRules", D, "Exchange", 2, ip=RIP,
    ClientIPAddress=RIP, ClientInfoString="Client=OWA;Action=ViaProxy", MailboxOwnerUPN=upn(D),
    OperationProperties=[{"Name": "RuleName", "Value": ".."},
                         {"Name": "RuleOperation", "Value": "AddMailboxRule"},
                         {"Name": "RuleCondition", "Value": "From contains 'billing@coastalfreight.example'"},
                         {"Name": "RuleActions", "Value": '[{"ActionType":"Delete"},{"ActionType":"MarkAsRead"}]'},
                         {"Name": "RuleState", "Value": "Enabled"}])
# 5. collection: mailbox reads and searches from the replay host
for i in range(30):
    ts = T("2026-11-18T14:45:00") + dt.timedelta(minutes=R.uniform(0, 85))
    ual(ts, "MailItemsAccessed", D, "Exchange", 50, ip=RIP, ClientIPAddress=RIP,
        ClientInfoString=f"Client=OWA;{UA_CHROME_LINUX};", MailboxOwnerUPN=upn(D),
        OperationCount=R.randint(12, 60), SessionId=att_sess,
        OperationProperties=params(MailAccessType=R.choice(["Bind", "Bind", "Sync"]), IsThrottled="False"),
        Folders=[{"Path": R.choice(["\\Inbox", "\\Inbox\\Vendors", "\\Sent Items", "\\Archive"]), "FolderItems": []}])
for ts, q in [("2026-11-18T14:52:31", "invoice"), ("2026-11-18T14:55:02", "wire transfer"),
              ("2026-11-18T15:03:44", "bank details"), ("2026-11-18T15:04:10", "coastal freight")]:
    ual(T(ts), "SearchQueryPerformed", D, "Exchange", 132, ip=RIP, ClientIPAddress=RIP,
        ClientInfoString="Client=OWA", MailboxOwnerUPN=upn(D), QueryText=q, SearchQueryInitiator="OWA")
# 6. persistence: attacker registers their own authenticator
ual(T("2026-11-18T15:05:29"), "User registered security info.", D, "AzureActiveDirectory", 8,
    ObjectId=upn(D), ResultStatus="Success",
    ExtendedProperties=[{"Name": "additionalDetails", "Value": "User registered Authenticator App with Notification and Code"}],
    Target=[{"ID": upn(D), "Type": 5}], Actor=[{"ID": upn(D), "Type": 5}])
# 7. lure hosted in OneDrive, shared anonymously
ual(T("2026-11-18T15:20:16"), "FileUploaded", D, "OneDrive", 6, ip=RIP,
    ObjectId="https://harborline-my.sharepoint.example/personal/dana_whitfield/Documents/Harborline_Remittance_Update.pdf",
    SourceFileName="Harborline_Remittance_Update.pdf", UserAgent=UA_CHROME_LINUX)
ual(T("2026-11-18T15:21:02"), "AnonymousLinkCreated", D, "OneDrive", 14, ip=RIP,
    ObjectId="https://harborline-my.sharepoint.example/personal/dana_whitfield/Documents/Harborline_Remittance_Update.pdf",
    SourceFileName="Harborline_Remittance_Update.pdf", EventData="<Type>View</Type>", UserAgent=UA_CHROME_LINUX)
# Day 2: attacker returns with the new MFA method, sets forwarding and sends fraud mail
signin(T("2026-11-19T13:40:05"), D, "replay", app="Office 365 Exchange Online", session=uid(), device=False,
       ua=UA_CHROME_LINUX, os="Linux", browser="Chrome 131.0.0", authreq="multiFactorAuthentication",
       details=MFA_OK)
for i in range(8):
    ts = T("2026-11-19T13:41:00") + dt.timedelta(minutes=R.uniform(0, 70))
    signin(ts, D, "replay", app="Office 365 Exchange Online", interactive=False, device=False,
           ua=UA_CHROME_LINUX, os="Linux", browser="Chrome 131.0.0")
ual(T("2026-11-19T13:52:18"), "Set-Mailbox", D, "Exchange", 1, ip=RIP, port=True,
    ObjectId=f"{TENANT}/Users/Dana Whitfield",
    Parameters=params(Identity=upn(D), ForwardingSmtpAddress="smtp:d.whitfield.remit@mailbox-relay.example",
                      DeliverToMailboxAndForward="True"))
subjects = ["RE: Invoice 88412 - updated remittance details", "Updated banking information for December payments",
            "RE: Coastal Freight - payment instructions", "Urgent: confirm new ACH details"]
for i, s in enumerate(subjects):
    ts = T("2026-11-19T14:10:00") + dt.timedelta(minutes=4 * i + R.uniform(0, 3))
    ual(ts, "Send", D, "Exchange", 2, ip=RIP, ClientIPAddress=RIP, ClientInfoString=f"Client=OWA;{UA_CHROME_LINUX};",
        MailboxOwnerUPN=upn(D), Item={"Subject": s, "ParentFolder": {"Path": "\\Sent Items"},
                                      "InternetMessageId": f"<{uid()}@{TENANT}>"})
for i, n in enumerate([10, 9, 9]):
    ts = T("2026-11-19T14:40:00") + dt.timedelta(minutes=2 * i)
    ual(ts, "SoftDelete", D, "Exchange", 3, ip=RIP, ClientIPAddress=RIP, ClientInfoString="Client=OWA",
        MailboxOwnerUPN=upn(D),
        AffectedItems=[{"Subject": R.choice(subjects), "ParentFolder": {"Path": "\\Sent Items"}} for _ in range(n)])
# Remediation by IT (evening Nov 19)
ual(T("2026-11-19T21:15:40"), "Reset user password.", "it.admin", "AzureActiveDirectory", 8,
    ObjectId=upn(D), ResultStatus="Success", Target=[{"ID": upn(D), "Type": 5}],
    Actor=[{"ID": f"it.admin@{TENANT}", "Type": 5}])
ual(T("2026-11-19T21:18:02"), "Remove-InboxRule", "it.admin", "Exchange", 1, ip=LOC["office"]["ip"], port=True,
    ObjectId=f"{TENANT}/Users/Dana Whitfield\\.", Parameters=params(Identity=f"{upn(D)}\\.", Confirm="False"))
# attacker comes back after the reset and fails
for ts in ["2026-11-20T02:10:33", "2026-11-20T02:11:05"]:
    signin(T(ts), D, "replay", app="Office 365 Exchange Online", code=50126, device=False, ua=UA_CHROME_LINUX,
           os="Linux", browser="Chrome 131.0.0", reason="Error validating credentials due to invalid username or password.",
           ca="notApplied")

# ------------------------------------------------------------ Marcus: MFA fatigue
M = "marcus.reyes"
signin(T("2026-11-21T08:10:02"), M, "fatigue", app="OfficeHome", code=50074, device=False, ua=UA_CHROME_LINUX,
       os="Linux", browser="Chrome 131.0.0", reason="Strong Authentication is required.", ca="notApplied",
       details=[{"authenticationMethod": "Password", "succeeded": True, "authenticationStepResultDetail": "Correct password"}])
for i in range(8):
    ts = T("2026-11-21T08:11:00") + dt.timedelta(minutes=1.6 * i + R.uniform(0, 1))
    signin(ts, M, "fatigue", app="OfficeHome", code=500121, device=False, ua=UA_CHROME_LINUX, os="Linux",
           browser="Chrome 131.0.0", reason="Authentication failed during strong authentication request.",
           ca="notApplied",
           details=[{"authenticationMethod": "Password", "succeeded": True, "authenticationStepResultDetail": "Correct password"},
                    {"authenticationMethod": "Mobile app notification", "succeeded": False,
                     "authenticationStepResultDetail": "MFA denied; user declined the authentication"}])

# ------------------------------------------------ Password spray -> svc.scanner
targets = ["dana.whitfield", "marcus.reyes", "priya.nair", "jon.okafor", "it.admin",
           "info", "accounts", "admin", "hr", "payroll", "svc.scanner"]
t = T("2026-11-22T06:00:12")
for rnd in range(2):
    for tgt in targets:
        t += dt.timedelta(seconds=R.uniform(20, 60))
        if tgt == "svc.scanner" and rnd == 1:
            continue
        missing = tgt not in USERS
        signin(t, tgt, "spray", app="Office 365 Exchange Online", client="Authenticated SMTP", ua="BAV2ROPC",
               device=False, os="", browser="", ca="notApplied",
               code=50034 if missing else 50126,
               reason="The user account does not exist in the directory." if missing
               else "Error validating credentials due to invalid username or password.")
t += dt.timedelta(seconds=40)
for i in range(4):
    signin(t + dt.timedelta(minutes=6 * i), "svc.scanner", "spray", app="Office 365 Exchange Online",
           client="Authenticated SMTP", ua="BAV2ROPC", device=False, os="", browser="", ca="notApplied")

# ---------------------------------------------------------- message trace
MT = []
CONTACTS_EXT = ["ap@coastalfreight.example", "billing@coastalfreight.example", "accounts@lakeshoremetals.example",
                "remit@prairieparts.example", "ar@northgatepackaging.example", "finance@tristatefuel.example"]
CONTACTS_INT = [upn(u) for u in ("marcus.reyes", "priya.nair", "jon.okafor", "it.admin")]


def mt(ts, sender, rcpt, subject, status="Delivered", from_ip="", size=None):
    MT.append({"Received": ts.strftime("%Y-%m-%dT%H:%M:%S.0000000Z"), "SenderAddress": sender,
               "RecipientAddress": rcpt, "Subject": subject, "Status": status, "ToIP": "", "FromIP": from_ip,
               "Size": size or R.randint(18000, 90000), "MessageId": f"<{uid()}@{TENANT}>",
               "MessageTraceId": uid()})


for d in range(24):
    day = start + dt.timedelta(days=d)
    if day.weekday() >= 5:
        continue
    for _ in range(R.randint(3, 7)):
        ts = T(f"{day}T13:30:00") + dt.timedelta(minutes=R.uniform(0, 480))
        if R.random() < 0.5:
            mt(ts, upn(D), R.choice(CONTACTS_EXT + CONTACTS_INT), R.choice(SUBJECTS))
        else:
            mt(ts, R.choice(CONTACTS_EXT + CONTACTS_INT), upn(D), R.choice(SUBJECTS))
# attacker mass-mails a OneDrive lure from Dana's mailbox
lure_ext = [f"{n}@{dom}" for n in ("ap", "billing", "accounts", "finance", "ar") for dom in
            ("coastalfreight.example", "lakeshoremetals.example", "prairieparts.example", "northgatepackaging.example",
             "tristatefuel.example", "rivertonsupply.example", "bluelinecartage.example", "summitpallet.example")]
lure_int = [upn(u) for u in ("marcus.reyes", "priya.nair", "jon.okafor", "it.admin")] + \
           [f"{n}@{TENANT}" for n in ("ap-shared", "shipping", "dispatch", "hr", "payroll", "sales", "frontdesk",
                                       "warehouse", "receiving", "claims", "safety", "fleet", "purchasing",
                                       "controller", "treasury", "credit", "collections", "it", "facilities", "ops")]
t0 = T("2026-11-18T15:31:00")
for i, r in enumerate(lure_ext + lure_int):
    mt(t0 + dt.timedelta(seconds=8 * i), upn(D), r, "Harborline - Remittance Update (Shared document)",
       status="Delivered" if R.random() > 0.05 else "Failed")
for i, s_ in enumerate(subjects):
    for r in R.sample(CONTACTS_EXT, 2):
        mt(T("2026-11-19T14:10:00") + dt.timedelta(minutes=4 * i, seconds=R.uniform(0, 50)), upn(D), r, s_)
mt(T("2026-11-20T15:02:11"), "billing@coastalfreight.example", upn(D), "RE: Updated banking information for December payments")
MT.sort(key=lambda r: r["Received"])

# ------------------------------------------------- Entra directory audit (Graph)
DIR = []


def daudit(ts, activity, category, actor, target_type, target_name, target_upn=None, ip=None, props=(), details=(),
           service="Core Directory", op="Update", target_id=None):
    DIR.append({
        "id": f"Directory_{uid()}", "category": category, "correlationId": uid(), "result": "success",
        "resultReason": "", "activityDisplayName": activity,
        "activityDateTime": ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ")[:-4] + "Z", "loggedByService": service,
        "operationType": op,
        "initiatedBy": {"app": None, "user": {"id": USERS.get(actor.split("@")[0], {}).get("id", uid()),
                                              "displayName": None, "userPrincipalName": upn(actor),
                                              "ipAddress": ip or "", "userType": None}},
        "targetResources": [{"id": target_id or uid(), "displayName": target_name, "type": target_type,
                             "userPrincipalName": target_upn, "groupType": None,
                             "modifiedProperties": [{"displayName": k, "oldValue": None, "newValue": json.dumps(v)}
                                                    for k, v in props]}],
        "additionalDetails": [{"key": k, "value": v} for k, v in details],
    })


daudit(T("2026-11-03T15:20:44"), "Update conditional access policy", "Policy", "it.admin", "Policy",
       "Block legacy authentication", ip=LOC["office"]["ip"], service="Conditional Access",
       props=[("ConditionalAccessPolicy", '{"state":"enabledForReportingButNotEnforced"}')])
daudit(T("2026-11-10T14:05:12"), "Add user", "UserManagement", "it.admin", "User", "Temp Contractor",
       target_upn=f"temp.contractor@{TENANT}", ip=LOC["office"]["ip"], op="Add")
daudit(T("2026-11-18T14:31:05"), "Consent to application", "ApplicationManagement", D, "ServicePrincipal",
       "PERFECTDATA SOFTWARE", ip=RIP, op="Assign", target_id=sp_id,
       props=[("ConsentContext.IsAdminConsent", "False"), ("ConsentContext.OnBehalfOfAll", "False"),
              ("ConsentAction.Permissions", f"[] => [[Id: {uid()}, ClientId: {sp_id}, ConsentType: Principal, "
                                            f"Scope:  Mail.ReadWrite EWS.AccessAsUser.All offline_access User.Read, ]]; ")],
       details=[("User-Agent", UA_CHROME_LINUX)])
daudit(T("2026-11-18T15:05:29"), "User registered security info", "UserManagement", D, "User", "Dana Whitfield",
       target_upn=upn(D), ip=RIP, service="Authentication Methods", op="Add",
       details=[("Method", "Authenticator App with Notification and Code")])
daudit(T("2026-11-19T21:15:40"), "Reset user password", "UserManagement", "it.admin", "User", "Dana Whitfield",
       target_upn=upn(D), ip=LOC["office"]["ip"], service="Self-service Password Management")
daudit(T("2026-11-21T14:02:10"), "Reset user password", "UserManagement", "it.admin", "User", "Marcus Reyes",
       target_upn=upn(M), ip=LOC["office"]["ip"], service="Self-service Password Management")
DIR.sort(key=lambda r: r["activityDateTime"])

# --------------------------------------------------- snapshots (collected Nov 24)
SNAP = {}
rule_cols = ["UserName", "RuleName", "Enabled", "Priority", "RuleIdentity", "StopProcessingRules", "CopyToFolder",
             "MoveToFolder", "RedirectTo", "ForwardTo", "ForwardAsAttachmentTo", "ApplyCategory", "MarkImportance",
             "MarkAsRead", "DeleteMessage", "SoftDeleteMessage", "From", "SubjectContainsWords",
             "SubjectOrBodyContainsWords", "BodyContainsWords", "HasAttachment", "Description", "InError", "ErrorType"]


def rule_row(**kw):
    row = {c: "" for c in rule_cols}
    row.update({"Enabled": "True", "StopProcessingRules": "False", "MarkAsRead": "False", "DeleteMessage": "False",
                "SoftDeleteMessage": "False", "HasAttachment": "False", "InError": "False",
                "RuleIdentity": str(R.getrandbits(60)), "Priority": "1"})
    row.update(kw)
    return row


SNAP["Rules/InboxRules.csv"] = [
    rule_row(UserName=upn(D), RuleName="..", DeleteMessage="True", MarkAsRead="True",
             From="billing@coastalfreight.example",
             Description="If the message:\r\n\tis received from 'billing@coastalfreight.example'\r\nTake the following actions:\r\n\tdelete the message\r\n\tmark the message as read"),
    rule_row(UserName="jon.okafor@" + TENANT, RuleName="Newsletters", MoveToFolder="Newsletters",
             From="news@industryweekly.example"),
    rule_row(UserName="priya.nair@" + TENANT, RuleName="Travel confirmations", MoveToFolder="Archive",
             From="noreply@travelportal.example"),
    # pre-dates the audit window: only the snapshot shows it
    rule_row(UserName="ap-shared@" + TENANT, RuleName="Sync", ForwardTo='"ap.harborline" [SMTP:ap.harborline.sync@freemail.example]',
             StopProcessingRules="True", MarkAsRead="True", SubjectOrBodyContainsWords="invoice, payment, remittance"),
]
SNAP["Rules/TransportRules.csv"] = [
    {"Name": "External sender disclaimer", "Description": "If the message:\r\n\tIs received from 'Outside the organization'\r\nTake the following actions:\r\n\tPrepend the subject of the message with '[EXTERNAL] '",
     "CreatedBy": "Harborline IT Admin", "WhenChanged": "2026-03-02T15:11:09Z", "State": "Enabled", "Priority": "0", "Mode": "Enforce"},
    {"Name": "Vendor portal allow", "Description": "If the message:\r\n\tIncludes these words in the sender's address: 'rivertonsupply.example'\r\nTake the following actions:\r\n\tSet the spam confidence level (SCL) to '-1'",
     "CreatedBy": "Harborline IT Admin", "WhenChanged": "2026-06-14T18:40:00Z", "State": "Enabled", "Priority": "1", "Mode": "Enforce"},
]
oauth_cols = ["PermissionType", "AppId", "ClientObjectId", "AppDisplayName", "ResourceObjectId", "ResourceDisplayName",
              "Permission", "ConsentType", "PrincipalObjectId", "PrincipalDisplayName", "Homepage", "PublisherName",
              "ReplyUrls", "ExpiryTime", "CreatedDateTime", "AppOwnerOrganizationId", "ApplicationStatus"]
oauth = []
for scope in ("Mail.ReadWrite", "EWS.AccessAsUser.All", "offline_access", "User.Read"):
    oauth.append(dict(zip(oauth_cols, ["Delegated", APPS["PERFECTDATA SOFTWARE"], sp_id, "PERFECTDATA SOFTWARE", uid(),
                                       "Office 365 Exchange Online" if "EWS" in scope else "Microsoft Graph", scope,
                                       "Principal", USERS[D]["id"], "Dana Whitfield", "", "", "https://localhost/",
                                       "", "2026-11-18T14:31:05Z", uid(), "Enabled"])))
zoom_sp = uid()
for who in ("Marcus Reyes", "Priya Nair", "Jon Okafor"):
    oauth.append(dict(zip(oauth_cols, ["Delegated", uid(), zoom_sp, "Zoom", uid(), "Microsoft Graph", "User.Read",
                                       "Principal", uid(), who, "https://zoom.example", "Zoom Video Communications",
                                       "https://zoom.example/auth", "", "2025-02-11T16:00:00Z", uid(), "Enabled"])))
oauth.append(dict(zip(oauth_cols, ["Application", uid(), uid(), "Harborline Mail Archiver", uid(),
                                   "Office 365 Exchange Online", "full_access_as_app", "AllPrincipals", "", "", "",
                                   "", "", "", "2024-08-01T12:00:00Z", uid(), "Enabled"])))
SNAP["EntraID/OAuthPermissions/OAuthPermissions.csv"] = oauth
mfa_cols = ["user", "MFAstatus", "email", "fido2", "app", "password", "phone", "softwareoath", "hellobusiness",
            "temporaryAccessPass", "certificateBasedAuthConfiguration", "qrcodepin"]
SNAP["EntraID/MFA/MFA-AuthenticationMethods.csv"] = [
    dict(zip(mfa_cols, [upn(u), st, "False", "False", app, "True", ph, "False", "False", "False", "False", "False"]))
    for u, st, app, ph in [("dana.whitfield", "Enabled", "True", "False"), ("marcus.reyes", "Enabled", "True", "True"),
                           ("priya.nair", "Enabled", "True", "False"), ("jon.okafor", "Enabled", "True", "False"),
                           ("it.admin", "Enabled", "True", "True"), ("svc.scanner", "Disabled", "False", "False"),
                           ("temp.contractor", "Disabled", "False", "False")]]
SNAP["EntraID/IdentityProtection/RiskyUsers.csv"] = [
    {"Id": USERS[D]["id"], "IsDeleted": "False", "IsProcessing": "False", "RiskDetail": "none",
     "RiskLastUpdatedDateTime": "2026-11-18T14:25:00Z", "RiskLevel": "high", "RiskState": "atRisk",
     "UserDisplayName": "Dana Whitfield", "UserPrincipalName": upn(D), "AdditionalProperties": "{}"},
    {"Id": USERS["svc.scanner"]["id"], "IsDeleted": "False", "IsProcessing": "False", "RiskDetail": "none",
     "RiskLastUpdatedDateTime": "2026-11-22T09:00:00Z", "RiskLevel": "medium", "RiskState": "atRisk",
     "UserDisplayName": "Scanner Service", "UserPrincipalName": upn("svc.scanner"), "AdditionalProperties": "{}"},
]
rd_cols = ["Activity", "ActivityDateTime", "AdditionalInfo", "CorrelationId", "DetectedDateTime", "IPAddress", "Id",
           "LastUpdatedDateTime", "City", "CountryOrRegion", "State", "RequestId", "RiskDetail", "RiskEventType",
           "RiskLevel", "RiskState", "DetectionTimingType", "Source", "TokenIssuerType", "UserDisplayName", "UserId",
           "UserPrincipalName", "AdditionalProperties"]
SNAP["EntraID/IdentityProtection/RiskyDetections.csv"] = [
    dict(zip(rd_cols, ["signin", "2026-11-18T14:02:11Z", "", uid(), "2026-11-18T14:02:40Z", LOC["aitm_proxy"]["ip"], uid(),
                       "2026-11-18T14:02:40Z", "Amsterdam", "NL", "North Holland", uid(), "none", "unfamiliarFeatures",
                       "medium", "atRisk", "realtime", "IdentityProtection", "AzureAD", "Dana Whitfield",
                       USERS[D]["id"], upn(D), "{}"])),
    dict(zip(rd_cols, ["signin", "2026-11-18T14:19:40Z", "", uid(), "2026-11-18T14:25:00Z", RIP, uid(),
                       "2026-11-18T14:25:00Z", "Lagos", "NG", "Lagos", uid(), "none", "anomalousToken", "high",
                       "atRisk", "offline", "IdentityProtection", "AzureAD", "Dana Whitfield", USERS[D]["id"],
                       upn(D), "{}"])),
    dict(zip(rd_cols, ["signin", "2026-11-22T06:16:15Z", "", uid(), "2026-11-22T09:00:00Z", LOC["spray"]["ip"], uid(),
                       "2026-11-22T09:00:00Z", "Roubaix", "FR", "Hauts-de-France", uid(), "none", "passwordSpray",
                       "medium", "atRisk", "offline", "IdentityProtection", "AzureAD", "Scanner Service",
                       USERS["svc.scanner"]["id"], upn("svc.scanner"), "{}"])),
]
ca_cols = ["DisplayName", "Id", "State", "CreatedDateTime", "ModifiedDateTime", "Description", "IncludeUsers",
           "ExcludeUsers", "IncludeGroups", "ExcludeGroups", "IncludeRoles", "ExcludeRoles", "IncludeApplications",
           "ExcludeApplications", "ClientAppTypes", "IncludePlatforms", "ExcludePlatforms", "IncludeLocations",
           "ExcludeLocations", "UserRiskLevels", "UserActions", "SignInRiskLevels", "ServicePrincipalRiskLevels",
           "IncludeDeviceStates", "ExcludeDeviceStates", "DeviceFilter"]
blank = {c: "" for c in ca_cols}
SNAP["EntraID/ConditionalAccess/ConditionalAccessPolicy.csv"] = [
    {**blank, "DisplayName": "Require MFA for all users", "Id": uid(), "State": "enabled",
     "CreatedDateTime": "2025-01-10T12:00:00Z", "ModifiedDateTime": "2026-02-01T12:00:00Z", "IncludeUsers": "All",
     "ExcludeUsers": f"{USERS['svc.scanner']['id']} (Scanner Service)", "IncludeApplications": "All",
     "ClientAppTypes": "browser, mobileAppsAndDesktopClients"},
    {**blank, "DisplayName": "Block legacy authentication", "Id": uid(), "State": "enabledForReportingButNotEnforced",
     "CreatedDateTime": "2025-01-10T12:00:00Z", "ModifiedDateTime": "2026-11-03T15:20:44Z", "IncludeUsers": "All",
     "IncludeApplications": "All", "ClientAppTypes": "exchangeActiveSync, other"},
]
perm_cols = ["UserPrincipalName", "DisplayName", "RecipientTypeDetails", "FullAccessUsers", "FullAccessPermissions",
             "SendAsUsers", "SendAsPermissions", "SendOnBehalfUsers", "CalendarUsers", "CalendarPermissions",
             "InboxUsers", "InboxPermissions", "FullAccessCount", "SendAsCount", "SendOnBehalfCount",
             "CalendarPermissionCount", "InboxPermissionCount"]
pb = {c: "" for c in perm_cols}
SNAP["Mailbox/MailboxPermissions.csv"] = [
    {**pb, "UserPrincipalName": f"ap-shared@{TENANT}", "DisplayName": "AP Shared", "RecipientTypeDetails": "SharedMailbox",
     "FullAccessUsers": f"Jon Okafor (jon.okafor@{TENANT}); Dana Whitfield ({upn(D)})",
     "FullAccessPermissions": f"Jon Okafor (jon.okafor@{TENANT}) - Rights: FullAccess, Deny: False, Inheritance: All | Dana Whitfield ({upn(D)}) - Rights: FullAccess, Deny: False, Inheritance: All",
     "FullAccessCount": "2", "SendAsCount": "0", "SendOnBehalfCount": "0", "CalendarPermissionCount": "0", "InboxPermissionCount": "0"},
    {**pb, "UserPrincipalName": upn(M), "DisplayName": "Marcus Reyes", "RecipientTypeDetails": "UserMailbox",
     "InboxUsers": "Default () - Reviewer", "InboxPermissions": "Default: Reviewer", "FullAccessCount": "0",
     "SendAsCount": "0", "SendOnBehalfCount": "0", "CalendarPermissionCount": "0", "InboxPermissionCount": "1"},
]
as_cols = ["UserPrincipalName", "DisplayName", "RecipientTypeDetails", "AuditEnabled", "AuditBypassEnabled",
           "DefaultAuditSet", "OwnerAuditActions", "OwnerAuditActionsCount", "DelegateAuditActions",
           "DelegateAuditActionsCount", "AdminAuditActions", "AdminAuditActionsCount", "EffectiveAuditState"]
owner_actions = "ApplyRecord, HardDelete, MailItemsAccessed, MailboxLogin, MoveToDeletedItems, Send, SoftDelete, Update, UpdateFolderPermissions, UpdateInboxRules"
SNAP["Mailbox/MailboxAuditStatus.csv"] = [
    dict(zip(as_cols, [upn(u), USERS.get(u, {}).get("name", u), "UserMailbox", "True",
                       "True" if u == "svc.scanner" else "False", "Admin, Delegate, Owner", owner_actions, "10",
                       "ApplyRecord, Create, HardDelete, MoveToDeletedItems, SendAs, SendOnBehalf, SoftDelete, Update", "8",
                       "ApplyRecord, Create, HardDelete, MoveToDeletedItems, Send, SendAs, SoftDelete, Update", "8",
                       "Bypassed" if u == "svc.scanner" else "Enabled"]))
    for u in ("dana.whitfield", "marcus.reyes", "priya.nair", "jon.okafor", "it.admin", "svc.scanner")]
user_cols = ["UserPrincipalName", "DisplayName", "Id", "Department", "JobTitle", "AccountEnabled", "CreatedDateTime",
             "LastPasswordChangeDateTime", "UserType", "OnPremisesSyncEnabled", "Mail", "LastSignInDateTime",
             "LastNonInteractiveSignInDateTime", "IdentityProvider", "City", "Country", "UsageLocation"]
pw_changed = {"dana.whitfield": "2026-11-19T21:15:40Z", "marcus.reyes": "2026-11-21T14:02:10Z",
              "svc.scanner": "2024-03-18T12:00:00Z"}
dept = {"dana.whitfield": ("Finance", "Accounts Payable Manager"), "marcus.reyes": ("Finance", "Chief Financial Officer"),
        "priya.nair": ("Sales", "Account Executive"), "jon.okafor": ("Operations", "Dispatcher"),
        "it.admin": ("IT", "Administrator"), "svc.scanner": ("IT", "Service account")}
SNAP["EntraID/Users/Users.csv"] = [
    dict(zip(user_cols, [upn(u), USERS[u]["name"], USERS[u]["id"], dept[u][0], dept[u][1], "True", "2023-05-01T12:00:00Z",
                         pw_changed.get(u, "2026-06-01T12:00:00Z"), "Member", "False", upn(u), "2026-11-24T14:00:00Z",
                         "2026-11-24T20:00:00Z", TENANT, "Indianapolis", "United States", "US"]))
    for u in USERS] + [dict(zip(user_cols, [f"temp.contractor@{TENANT}", "Temp Contractor", uid(), "Operations",
                                             "Contractor", "True", "2026-11-10T14:05:12Z", "2026-11-10T14:05:12Z",
                                             "Member", "False", "", "", "", TENANT, "", "", "US"]))]
SNAP["EntraID/Roles/AdminUsers.csv"] = [
    {"Role": "Global Administrator", "UserName": f"it.admin@{TENANT}", "UserId": USERS["it.admin"]["id"],
     "DisplayName": "Harborline IT Admin", "Department": "IT", "JobTitle": "Administrator", "AccountEnabled": "True",
     "CreatedDateTime": "2023-05-01T12:00:00Z", "LastInteractiveSignIn": "2026-11-24T14:00:00Z",
     "LastNonInteractiveSignIn": "2026-11-24T20:00:00Z"},
    {"Role": "Exchange Administrator", "UserName": f"it.admin@{TENANT}", "UserId": USERS["it.admin"]["id"],
     "DisplayName": "Harborline IT Admin", "Department": "IT", "JobTitle": "Administrator", "AccountEnabled": "True",
     "CreatedDateTime": "2023-05-01T12:00:00Z", "LastInteractiveSignIn": "2026-11-24T14:00:00Z",
     "LastNonInteractiveSignIn": "2026-11-24T20:00:00Z"},
]
al_cols = ["Id", "Title", "Category", "Severity", "Status", "CreatedDateTime", "EventDateTime", "LastModifiedDateTime",
           "AssignedTo", "Description", "DetectionSource", "AffectedUser", "AffectedHost", "Provider"]
SNAP["EntraID/SecurityAlerts/SecurityAlerts.csv"] = [
    dict(zip(al_cols, [uid(), "Anomalous Token", "InitialAccess", "high", "newAlert", "2026-11-18T14:26:00Z",
                       "2026-11-18T14:19:40Z", "2026-11-18T14:26:00Z", "", "Token replayed from an unusual location.",
                       "azureAdIdentityProtection", upn(D), "", "IPC"])),
    dict(zip(al_cols, [uid(), "Suspicious inbox manipulation rule", "DefenseEvasion", "medium", "newAlert",
                       "2026-11-18T14:52:00Z", "2026-11-18T14:38:47Z", "2026-11-18T14:52:00Z", "",
                       "A suspicious inbox rule was created.", "microsoftDefenderForCloudApps", upn(D), "", "MCAS"])),
]
dev_cols = ["CreatedDateTime", "DeviceId", "ObjectId", "AccountEnabled", "DeviceOwnership", "DisplayName",
            "EnrollmentType", "IsCompliant", "IsManaged", "IsRooted", "ManagementType", "DeviceCategory",
            "OperatingSystem", "OperatingSystemVersion", "Manufacturer", "Model", "LastSignInDateTime"]
SNAP["EntraID/Devices/Devices.csv"] = [
    dict(zip(dev_cols, ["2025-03-01T12:00:00Z", USERS[u]["device"], uid(), "True", "Company",
                        USERS[u]["name"].split(" ")[0].upper() + "-LT", "AzureDomainJoined", "True", "True", "False",
                        "MDM", "", USERS[u]["os"] or "Windows", "10.0.22631", "Dell", "Latitude 7440",
                        "2026-11-24T14:00:00Z"]))
    for u in USERS if USERS[u]["os"]] + [
    dict(zip(dev_cols, ["2026-11-18T15:12:00Z", uid(), uid(), "True", "Personal", "DESKTOP-7Q2XK1", "", "False",
                        "False", "False", "", "", "Windows", "10.0.19045", "", "", "2026-11-19T13:40:00Z"]))]

# ------------------------------------------------------------------- write out
SIGNINS_I.sort(key=lambda r: r["createdDateTime"])
SIGNINS_N.sort(key=lambda r: r["createdDateTime"])
UAL.sort(key=lambda r: r["CreationTime"])
for r in SIGNINS_I:
    r["signInEventTypes"] = ["interactiveUser"]
for r in SIGNINS_N:
    r["signInEventTypes"] = ["nonInteractiveUser"]


def wcsv(rel, rows, cols=None):
    path = OUT / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    cols = cols or list(rows[0].keys())
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, quoting=csv.QUOTE_ALL, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def wconcat(rel, records, page=250):
    """Extractor-Suite style: one JSON array appended per page of results."""
    path = OUT / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        for i in range(0, len(records), page):
            fh.write(json.dumps(records[i:i + page], indent=2) + "\n")


import shutil  # noqa: E402
for old in ("signins_interactive.json", "signins_noninteractive.json", "ual_export.csv"):
    (OUT / old).unlink(missing_ok=True)
for d_ in ("UnifiedAuditLog", "EntraID", "Rules", "Mailbox", "MessageTrace"):
    shutil.rmtree(OUT / d_, ignore_errors=True)

# Unified Audit Log in Extractor-Suite's default CSV shape (Search-UnifiedAuditLog objects)
wcsv("UnifiedAuditLog/UAL-Combined.csv", [
    {"RecordType": RT.get(ad["RecordType"], ad["RecordType"]),
     "CreationDate": dt.datetime.strptime(ad["CreationTime"], "%Y-%m-%dT%H:%M:%S").strftime("%m/%d/%Y %I:%M:%S %p"),
     "UserIds": ad["UserId"], "Operations": ad["Operation"], "AuditData": json.dumps(ad, separators=(",", ":")),
     "ResultIndex": i + 1, "ResultCount": len(UAL), "Identity": ad["Id"], "IsValid": "True", "ObjectState": "Unchanged"}
    for i, ad in enumerate(UAL)])
both = sorted(SIGNINS_I + SIGNINS_N, key=lambda r: r["createdDateTime"])
wconcat("EntraID/SignInLogs/SignInLogs-interactiveUser-nonInteractiveUser-Combined.json", both)
wconcat("EntraID/AuditLogs/AuditLogs-Combined.json", DIR)
wcsv(f"MessageTrace/{upn(D)}-MTL.csv", MT)
for rel, rows in SNAP.items():
    wcsv(rel, rows)
print(f"signins={len(both)} ual={len(UAL)} directory={len(DIR)} messagetrace={len(MT)} snapshots={len(SNAP)}")
