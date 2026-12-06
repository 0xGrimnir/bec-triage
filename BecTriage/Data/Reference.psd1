# Reference data and tunables for BecTriage.
# Edit freely: thresholds, provider lists and keyword lists all live here.
@{
    Defaults = @{
        HomeCountries        = @('US')
        WindowHours          = 24      # how long after a suspicious sign-in activity is correlated
        SprayMinUsers        = 5       # distinct accounts failing from one IP ...
        SprayWindowMin       = 60      # ... inside this many minutes
        BruteMinFailures     = 10
        BruteWindowMin       = 30
        FatigueMinDenials    = 3
        FatigueWindowMin     = 60
        MassDeleteItems      = 25
        MassDeleteWindowMin  = 60
        RareCountryShare     = 0.3     # share of active days below which a country is "rare" for an account
        TravelKmh            = 900
        TravelMinKm          = 500
        CountryHopHours      = 2       # used when no coordinates are available
        KnownIpDays          = 3
        UsualShare           = 0.5     # an address or network is "usual" for an account when it appears on this share of its active days (and at least KnownIpDays)
        TenantDomainShare    = 0.1     # when domains are inferred, a domain needs this share of accounts to count as the tenant's own
        MailBurstRecipients  = 30      # distinct recipients from one sender within MailBurstWindowMin
        MailBurstWindowMin   = 60
    }

    # Points per severity
    SeverityPoints = @{ info = 0; low = 5; medium = 12; high = 25; critical = 40 }

    # How points become a score and a verdict.
    #   LowCap            all low findings together add at most this much
    #   SameAddressExtra  sign-in findings about one address count once at the strongest severity, plus this for each further one
    #   Likely / Suspicious  score needed; Likely also needs a critical finding or high findings from two rules,
    #                        Suspicious needs at least one high or critical finding
    Scoring = @{ LowCap = 15; SameAddressExtra = 5; Likely = 60; Suspicious = 25 }

    # Rule catalogue: Id, Name, Source, ATT&CK, Kind (indicator = scored per account, posture = tenant configuration)
    Rules = @(
        @('SI-RISK', 'Entra ID risk detection on a successful sign-in', 'Sign-ins', 'T1078.004', 'indicator'),
        @('SI-SESSION', 'Session reused from another country (token replay / AiTM)', 'Sign-ins', 'T1550.004, T1557', 'indicator'),
        @('SI-TRAVEL', 'Impossible travel between successful sign-ins', 'Sign-ins', 'T1078.004', 'indicator'),
        @('SI-RARE-COUNTRY', 'Successful sign-in from a country unusual for the account', 'Sign-ins', 'T1078.004', 'indicator'),
        @('SI-HOSTING', 'Successful sign-in from a hosting / VPS network', 'Sign-ins', 'T1078.004', 'indicator'),
        @('SI-UNUSUAL-UA', 'Successful sign-in with a scripted or obsolete user agent', 'Sign-ins', 'T1078.004', 'indicator'),
        @('SI-LEGACY', 'Legacy authentication succeeded', 'Sign-ins', 'T1078.004', 'indicator'),
        @('SI-SPRAY', 'Password spray from one source IP', 'Sign-ins', 'T1110.003', 'indicator'),
        @('SI-BRUTE', 'Repeated password failures against one account', 'Sign-ins', 'T1110.001', 'indicator'),
        @('SI-SPRAY-SUCCESS', 'Successful sign-in from a spraying / brute-forcing IP', 'Sign-ins', 'T1110', 'indicator'),
        @('SI-MFA-FATIGUE', 'Burst of denied MFA prompts (password already known)', 'Sign-ins', 'T1621', 'indicator'),
        @('SI-IOC', 'Sign-in from an analyst-supplied IOC address', 'Sign-ins', '', 'indicator'),
        @('ID-RISK-DETECTION', 'Identity Protection risk detection', 'Risk detections', 'T1078.004', 'indicator'),
        @('ID-RISKY-USER', 'Account currently flagged risky by Identity Protection', 'Risky users', 'T1078.004', 'indicator'),
        @('MBX-INBOX-RULE', 'Suspicious inbox rule', 'Audit log / inbox rules', 'T1564.008, T1114.003', 'indicator'),
        @('MBX-RULE-REMOVED', 'Inbox rule removed or disabled', 'Audit log', '', 'indicator'),
        @('MBX-FORWARDING', 'Mailbox-level forwarding set', 'Audit log', 'T1114.003', 'indicator'),
        @('MBX-DELEGATION', 'Mailbox or folder permission granted', 'Audit log / permissions', 'T1098.002', 'indicator'),
        @('MBX-TRANSPORT', 'Transport rule redirecting, copying or exempting mail', 'Audit log / transport rules', 'T1114.003', 'indicator'),
        @('MBX-SEARCH', 'Mailbox searches for payment or security terms', 'Audit log', 'T1114.002', 'indicator'),
        @('MBX-MASS-DELETE', 'Bulk mail deletion', 'Audit log', 'T1070.008', 'indicator'),
        @('MBX-FLAGGED-IP', 'Mailbox and file activity from a flagged IP', 'Audit log', 'T1114.002, T1534', 'indicator'),
        @('MAIL-BURST', 'Burst of outbound mail to many recipients', 'Message trace', 'T1534, T1566', 'indicator'),
        @('MAIL-FRAUD-RCPT', 'External recipients of mail sent during suspicious activity', 'Message trace', 'T1534', 'indicator'),
        @('ID-CONSENT', 'OAuth application consent', 'Audit log / directory audit / OAuth grants', 'T1528', 'indicator'),
        @('ID-MFA-CHANGE', 'Authentication method registered or changed', 'Audit log / directory audit', 'T1556.006', 'indicator'),
        @('ID-ROLE', 'Directory role assigned', 'Audit log / directory audit / roles', 'T1098.003', 'indicator'),
        @('ID-APP-CREDS', 'Credentials added to an application', 'Audit log / directory audit', 'T1098.001', 'indicator'),
        @('ID-CA-CHANGE', 'Conditional Access policy changed', 'Directory audit', 'T1556.009', 'indicator'),
        @('ID-FEDERATION', 'Domain federation or authentication changed', 'Directory audit', 'T1484.002', 'indicator'),
        @('ID-USER-CREATED', 'Account created during suspicious activity', 'Directory audit / users', 'T1136.003', 'indicator'),
        @('SP-ANON-LINK', 'Anonymous sharing link created during suspicious activity', 'Audit log', '', 'indicator'),
        @('EXT-ALERT', 'Microsoft security alert for the account', 'Security alerts', '', 'indicator'),
        @('PST-NO-MFA', 'Accounts with no MFA method registered', 'MFA status', '', 'posture'),
        @('PST-LEGACY-AUTH', 'Legacy authentication not blocked by Conditional Access', 'Conditional Access', '', 'posture'),
        @('PST-CA-EXCLUSION', 'Accounts excluded from an enabled Conditional Access policy', 'Conditional Access', '', 'posture'),
        @('PST-AUDIT', 'Mailbox auditing disabled or bypassed', 'Mailbox audit status', '', 'posture'),
        @('PST-APP-MAILBOX', 'Application with tenant-wide mail or data permissions', 'OAuth grants', '', 'posture'),
        @('PST-NEW-DEVICE', 'Devices registered during the investigated period', 'Devices', '', 'posture')
    )

    # Hosting / VPS ASNs commonly seen in account-takeover infrastructure. A starter list.
    HostingAsns = @{
        14061 = 'DigitalOcean'; 63949 = 'Akamai (Linode)'; 20473 = 'Vultr (Choopa)'; 16276 = 'OVH'
        24940 = 'Hetzner'; 16509 = 'Amazon AWS'; 14618 = 'Amazon AWS'; 396982 = 'Google Cloud'
        9009 = 'M247'; 51167 = 'Contabo'; 60781 = 'Leaseweb'; 31898 = 'Oracle Cloud'
        45102 = 'Alibaba Cloud'; 132203 = 'Tencent Cloud'; 47583 = 'Hostinger'; 212238 = 'Datacamp'
        36352 = 'ColoCrossing'; 53667 = 'FranTech (BuyVM)'
    }

    # OAuth apps repeatedly reported in BEC intrusions. A starter list; verify against your threat intel.
    AbusedApps = @('perfectdata software', 'em client', 'newsletter software supermailer', 'sigparser', 'rclone')

    # Microsoft first-party app owner tenants (skipped when reviewing OAuth grants)
    MicrosoftTenants = @('f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47')

    RiskyScopes = @(
        'mail.read', 'mail.readwrite', 'mail.send', 'mail.readbasic', 'mail.readbasic.all', 'mailboxsettings.readwrite',
        'ews.accessasuser.all', 'full_access_as_user', 'full_access_as_app', 'imap.accessasuser.all', 'pop.accessasuser.all',
        'smtp.send', 'exchange.manage', 'files.read.all', 'files.readwrite.all', 'sites.readwrite.all', 'sites.fullcontrol.all',
        'contacts.read', 'user.readwrite.all', 'directory.readwrite.all', 'mail.read.shared', 'mail.readwrite.shared',
        'mail.send.shared', 'application.readwrite.all', 'rolemanagement.readwrite.directory', 'approleassignment.readwrite.all'
    )

    PasswordFailureCodes = @(50126, 50053, 50034, 50056)
    InterruptCodes       = @(50074, 50076, 50079, 50140, 50072, 50158, 50097, 50125, 50199, 81010, 81012)
    MfaDeniedCodes       = @(500121)

    LegacyClients = @(
        'exchange activesync', 'imap4', 'imap', 'pop3', 'pop', 'authenticated smtp', 'smtp', 'other clients',
        'mapi over http', 'offline address book', 'outlook anywhere (rpc over http)', 'exchange web services',
        'autodiscover', 'reporting web services', 'exchange online powershell'
    )

    # substring (lower case) = label
    UnusualUserAgents = @{
        'python-requests' = 'Python requests'; 'python-urllib' = 'Python urllib'; 'aiohttp' = 'Python aiohttp'
        'axios/' = 'axios'; 'node-fetch' = 'node-fetch'; 'go-http-client' = 'Go HTTP client'; 'curl/' = 'curl'
        'wget/' = 'wget'; 'okhttp' = 'OkHttp'; 'libwww-perl' = 'libwww-perl'; 'fasthttp' = 'fasthttp'
        'postmanruntime' = 'Postman'; 'powershell' = 'PowerShell'; 'msie ' = 'obsolete Internet Explorer'
        'windows nt 5.' = 'obsolete Windows (XP era)'; 'windows nt 6.0' = 'obsolete Windows (Vista)'
        'windows nt 6.1' = 'obsolete Windows 7'
    }

    StrongHideFolders = @('rss feeds', 'rss subscriptions', 'rss', 'conversation history', 'notes', 'sync issues',
                          'junk email', 'junk e-mail', 'deleted items', 'outbox', 'social activity notifications')
    WeakHideFolders   = @('archive')

    Keywords = @('invoice', 'payment', 'wire', 'remittance', 'bank', 'ach', 'routing', 'account number', 'transfer',
                 'w-2', 'w2', 'payroll', 'direct deposit', 'swift', 'iban', 'overdue', 'statement', 'hack', 'hacked',
                 'phish', 'phishing', 'compromise', 'compromised', 'fraud', 'suspicious', 'spam', 'virus', 'malware',
                 'password', 'helpdesk', 'help desk', 'it support', 'security')
}
