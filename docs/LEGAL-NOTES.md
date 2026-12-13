# SENTINEL-X Legal and Regulatory Notes

> Clarification of Legal Scope per SPEC §17 and Phase 6.

### Academic and Educational Notice
SENTINEL-X is an educational engineering project designed to demonstrate defensive security telemetry collection, detection engineering, and incident response automation. 

The documents provided in the `legal/` directory (`terms.md` and `privacy.md`), as well as the acceptable-use gates presented within the user interface, are **demonstration templates for instructional purposes only**.

### Important Disclaimers
1. **Not Legal Advice**: None of the terms, policies, or documentation within this repository constitute formal legal counsel or compliance advice. Organizations seeking compliance with GDPR, HIPAA, PCI-DSS, or local cybersecurity regulations must engage qualified legal counsel.
2. **Authorized Testing Only**: The REDLAB attack simulator is designed strictly for testing loopback and private testbench hardware owned and operated by the user. Unauthorized testing against third-party systems is prohibited by law.
3. **Application-Layer Scope**: Defensive actions (containment blocks and rate limiting) occur at the application reverse proxy / ASGI middleware level. They do not reconfigure operating system packet filters (iptables, nftables, Windows Filtering Platform) or hardware firewalls.
