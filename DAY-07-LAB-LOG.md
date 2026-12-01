# Day 07 Lab Log — Phase 7 Complete: Phishing and Email Security Investigation

**Phase Completed:** Phase 7 — Phishing and Email Security Investigation
**Focus:** Phishing triage methodology, IOC extraction, sender/URL/attachment analysis, social engineering identification, verdict writing, and SOC response planning

---

## Overview

Phases 1–6 built the lab's telemetry foundation and my SOC documentation
habits: Elastic, Wazuh, log fundamentals, high-volume triage, and formal ticket
and escalation writing. This phase changed lanes. Instead of live telemetry, it
was five simulated phishing reports, arriving the way they would in a real SOC
mailbox: a subject line, a sender, a body, and sometimes a link or an
attachment.

Every case asked the same questions. Who is this email really from, as opposed
to who it claims to be? Can any of its links or attachments be trusted? What
social engineering technique is it using, what is the attacker actually after,
and what would a SOC analyst do about it? Each answer became a formal ticket.
The phase ended with one incident report tying all five cases together, plus
lessons meant to carry into later phases like detection engineering and threat
intel.

---

## Final Phishing Incident Report

### Executive Summary

Five simulated phishing scenarios were investigated with SOC analyst
methodology: Microsoft 365 credential phishing, invoice attachment phishing,
executive impersonation/BEC, a fake Okta security alert, and a fake DocuSign
document review request. Each one went through sender/URL/attachment analysis,
IOC extraction, social engineering identification, a verdict, and SOC response
planning.

### Scope

Five simulated phishing reports submitted to a SOC mailbox.

### Cases Reviewed

| # | Case |
|---|---|
| 1 | Microsoft 365 password expiration phishing |
| 2 | Suspicious invoice ZIP attachment |
| 3 | CEO / executive impersonation BEC attempt |
| 4 | Fake Okta unusual sign-in alert |
| 5 | Fake DocuSign document review link |

### Key Findings

Brand impersonation showed up again and again: Microsoft, Okta, DocuSign, and
internal executive leadership. Several emails used urgency or fear to push
quick action, threatening account suspension, lockout, late fees, or a document
expiring. Across the credential-phishing cases, lookalike domains were the
strongest technical indicator. None of the "branded" senders actually used the
real brand's domain.

The delivery methods were just as telling. Several emails had no attachment at
all and were still malicious, so an empty attachment field doesn't mean a clean
email. The CEO/BEC email had no link or attachment whatsoever and was still a
genuine risk, because the attack was the conversation itself, not a payload.
The one case with an attachment used a ZIP file, a common wrapper for
executables, scripts, or macro-enabled documents.

Credential harvesting was the most common suspected goal. HTTPS didn't
indicate safety in any case, because a valid certificate says nothing about who
actually controls a domain. And display names were spoofed to look trustworthy
every time ("IT Support," "Security Alert," "CEO," "DocuSign Notification"); the
real sender address and domain were what decided each verdict.

### IOCs Identified

```text
support@micros0ft-security[.]com
micros0ft-security[.]com
micros0ft-security-login[.]com
hxxps://micros0ft-security-login[.]com/verify

billing@secure-invoices-payments[.]com
secure-invoices-payments[.]com
Invoice_INV-88421.zip

ceo.company.office@gmail[.]com
gmail[.]com
Subject: "Quick favor needed"

alerts@okta-verification[.]com
okta-verification[.]com
hxxps://okta-verification[.]com/security-check

notification@docusign-secure[.]net
docusign-secure[.]net
hxxps://docusign-secure[.]net/document/review?id=88421
```

### Analysis

Between them, the five cases covered typosquatting, brand impersonation,
urgency- and fear-based pressure, attachment-based delivery, fake security
alerts, document-signing impersonation, and business email compromise.

The Microsoft- and Okta-themed emails were assessed as likely credential
harvesting, each pairing a lookalike domain with an urgent account-security
story. The invoice ZIP was assessed as possible malware delivery, since the
risk sat in an unverified file rather than a link. The CEO email was assessed
as a BEC attempt: executive impersonation and urgency used to open a
conversation with no payload at all, with the financial ask expected to come
after a reply instead of up front. The DocuSign-themed email was assessed as
credential phishing through document-signing impersonation, and it reinforced
that a valid HTTPS certificate on the linked domain doesn't make the site
trustworthy.

The display name was never a reliable signal in any of the five. The sender's
actual domain, and the URL's actual domain where there was one, decided the
verdict every time.

### Impact Assessment

No real users or production systems were affected; these were simulated lab
scenarios. In a live environment, the same five cases left unaddressed could
realistically lead to credential theft, MFA/session token theft, malware
execution, initial access, account takeover, financial or vendor fraud, and
sensitive data disclosure.

### Recommended SOC Actions

1. Block confirmed malicious sender domains and URLs.
2. Search for other recipients across the mail environment (sender, subject,
   URL, domain).
3. Quarantine or remove matching emails.
4. Ask reporting users whether they clicked, replied, opened attachments, or
   entered credentials.
5. Reset passwords and revoke active sessions if credentials were entered.
6. Review identity provider sign-in logs for suspicious authentication
   activity.
7. Submit attachments or URLs to sandbox/reputation tools when safe to do so.
8. Escalate to incident response if malware execution, account compromise, or
   financial fraud is suspected.

### Final Verdict

The five cases spanned credential harvesting, possible malware delivery,
business email compromise, and brand impersonation. Together they exercised
the full phishing triage loop (IOC extraction, sender/URL/attachment analysis,
social engineering identification, verdict writing, and SOC response planning)
across delivery methods ranging from link-based to attachment-based to
conversation-only.

---

## Lessons Learned

Phishing doesn't need a link, and it doesn't need an attachment either. The
CEO/BEC case had neither and was still malicious; it was trying to open a
conversation as setup for a later ask. The Microsoft, Okta, and DocuSign cases
had no attachments and were still phishing, through a fake login, security, or
document link. BEC in particular often starts small. The opening message might
be nothing more than "Are you available?", and the real malicious ask usually
only arrives after the target replies.

Surface signals lie. HTTPS doesn't mean safe, because a malicious site can hold
a perfectly valid certificate; the domain, sender, URL path, and context are
what matter. Display names lie too. "IT Support," "Security Alert," "CEO," and
"DocuSign Notification" all looked legitimate, and the real sender address and
domain told the actual story every time. The strongest single indicator was the
lookalike domain: the same pattern repeated across three separate cases, a
domain built to *resemble* a trusted brand rather than belong to it.

Attachments get caution by default. A ZIP file is a common way to hide payloads,
scripts, or malicious documents, and it isn't something an analyst can clear by
reading the email around it.

And the write-up has to match the evidence. Phrasing like "the email appears
suspicious because…", "the likely goal is…", and "if credentials were
entered…" keeps a ticket to what's actually confirmed, instead of what hasn't
been proven yet.

---

## Final Status

**Phase 7 complete.**
