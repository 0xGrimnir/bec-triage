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

# ------------------------------------------------------------------- write out
SIGNINS_I.sort(key=lambda r: r["createdDateTime"])
SIGNINS_N.sort(key=lambda r: r["createdDateTime"])
UAL.sort(key=lambda r: r["CreationTime"])

(OUT / "signins_interactive.json").write_text(json.dumps(SIGNINS_I, indent=1))
(OUT / "signins_noninteractive.json").write_text(json.dumps(SIGNINS_N, indent=1))
with open(OUT / "ual_export.csv", "w", newline="", encoding="utf-8-sig") as fh:
    w = csv.writer(fh, quoting=csv.QUOTE_ALL)
    w.writerow(["RecordId", "CreationDate", "RecordType", "Operation", "UserId", "AuditData",
                "AssociatedAdminUnits", "AssociatedAdminUnitsNames"])
    for ad in UAL:
        w.writerow([ad["Id"], ad["CreationTime"] + ".0000000Z", RT.get(ad["RecordType"], ad["RecordType"]),
                    ad["Operation"], ad["UserId"], json.dumps(ad, separators=(",", ":")), "", ""])
print(f"interactive={len(SIGNINS_I)} noninteractive={len(SIGNINS_N)} ual={len(UAL)}")
