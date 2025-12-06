# Project Title: DNS Hygiene Portal (DHP)
### *Cleaning up Singapore’s Digital Waste to Prevent Scams*

---

## 1. The Situation
Singapore’s SMEs are digitizing faster than ever.
Under initiatives like "SMEs Go Digital," our local businesses—from logistics firms to hawkers—are moving online. "Uncle Lim," a typical business owner, is no longer running his own servers. Instead, he relies on a web of SaaS providers: Shopify for his store, Zendesk for support, and Heroku for marketing campaigns.

To secure this ecosystem, the CSA (Cyber Security Agency) has done an excellent job with the Internet Hygiene Portal. It ensures that Uncle Lim’s "Front Door" is locked by checking his SSL certificates and Email Security (DMARC). As a result, trust in the .sg domain space is incredibly high. Consumers trust that if they see a legitimate Singaporean domain, they are safe.

---

## 2. The Complication
But while the front door is locked, the back windows are wide open.
The problem isn't adoption; it’s abandonment.

When Uncle Lim cancels his Shopify subscription or stops his marketing campaign on Heroku, he stops paying the bill. But he almost always forgets to delete the DNS record.

This creates "Digital Waste"—dangling subdomains (like shop.lim-logistics.sg) that point to services that no longer exist.

This is a critical security failure known as Subdomain Takeover.
1.  The Threat: Scammers constantly scan for this "waste." They can claim these dangling subdomains in seconds.
2.  The Impact: Suddenly, shop.lim-logistics.sg—a trusted, legitimate domain—is hosting a phishing site or a crypto scam.
3.  The Failure: Current security tools fail SMEs in two ways:
    * They are too technical: Uncle Lim doesn't know what "CNAME" means.
    * They are too noisy: Hacker tools produce 90% false positives. If we alert Uncle Lim to a problem that isn't real, he will ignore us forever.

The current Internet Hygiene Portal does not check for this. We are leaving our SMEs vulnerable to being weaponized against their own customers.

---

## 3. The Resolution
Introducing the DNS Hygiene Portal (DHP).
We have built the missing module for Singapore’s internet safety. DHP is a specialized, zero-false-positive scanner designed specifically for non-technical business owners.

How It Works:
Unlike traditional scanners that guess based on error messages, DHP uses a Deterministic Verification Engine.
1.  Scan: We identify the SME's entire attack surface.
2.  Verify (The Innovation): We query the APIs of cloud providers (AWS, Heroku, GitHub) to confirm—with 100% certainty—if a resource is claimable.
3.  Remediate: We don’t just say "Vulnerable." We generate a "Fix-It Ticket"—simple, step-by-step instructions on exactly which record to delete in their DNS host.



The Value Proposition:
* For the SME: It is "Brand Insurance." It ensures their good name isn't used to rob their clients.
* For the Public: It acts like "Dengue Prevention" for the internet. By clearing stagnant DNS records, we remove the breeding ground for scammers.

Conclusion:
We cannot expect SMEs to be cybersecurity experts. But we can give them the tools to keep their house clean. The DNS Hygiene Portal takes the "Digital Waste" off our streets, making Singapore’s cyberspace safer for everyone.

---

### Why This Pitch Works
1.  It connects the Technical to the Human: It explains *Subdomain Takeover* not as a server error, but as a "forgotten subscription" (something everyone understands).
2.  It leverages existing trust: By referencing the CSA Internet Hygiene Portal, you position your tool as a natural upgrade/partner, not a competitor.
3.  It focuses on "Cleanliness": Using terms like "Digital Waste" and "Hygiene" resonates strongly with the Singaporean public good narrative.