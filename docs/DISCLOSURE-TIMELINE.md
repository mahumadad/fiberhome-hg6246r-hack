# Disclosure Timeline — FiberHome HG6246R (RP2952)

## Product

| Field | Value |
|-------|-------|
| Vendor | Fiberhome Telecommunication Technologies Co., Ltd. |
| Product | HG6246R |
| Firmware | RP2952 (compiled 2022-05-31) |
| Operator | CHL_MP (Movistar / Mundo Pacífico Chile) |
| Researcher | z3ro_m4d |
| Findings | 7 (2 Critical, 3 High, 1 Medium, 1 Low) |

## Timeline

| Date | Event |
|------|-------|
| 2026-11-19 | Security audit completed on own hardware. All testing performed on researcher-owned router in home network. Zero failed login attempts consumed, no persistent changes, internet never interrupted. |
| 2026-11-20 | Public repository published: https://github.com/mahumadad/fiberhome-hg6246r-hack — full documentation, cryptanalysis, and PoC scripts. |
| 2026-11-20 | **CVE IDs requested** via MITRE CNA-LR portal (Vulnogram). 7 CANs reserved and submitted for findings S1–S7: CAN-2026-2044234 through CAN-2026-2044242. |
| 2026-12-19 | **Vendor notification.** FiberHome publishes no PSIRT or security.txt. Report sent to support@fiberhome.com (cc info@fiberhome.com), the contacts listed at fiberhome.com/contactus.html. Previous researchers (Pierre Kim 2021, SecuriTeam 2017) documented inability to reach FiberHome. |
| 2026-12-19 | **ISP notification.** Movistar Chile and Mundo Pacífico notified through Chile's national CSIRT (ANCI, ayuda@anci.gob.cl), requesting coordination with both ISPs. Telefónica's VDP form was not used because it requires a confidentiality agreement incompatible with the existing public write-up. |
| 2026-XX-XX | CVE IDs assigned (pending MITRE review). |
| 2026-XX-XX | Advisory published to Full Disclosure, Exploit-DB, PacketStorm. |
| 2026-XX-XX | NVD publication requested via MITRE "Notify CVE about a Publication". |

## CVE IDs

| CAN (→ CVE) | Finding | Severity | CVSS 3.1 |
|-------------|---------|----------|----------|
| CAN-2026-2044234 | S1 — Unauthorized DHCP Write | High | 7.3 |
| CAN-2026-2044237 | S2 — Unauthorized Config Backup Download | Medium | 5.7 |
| CAN-2026-2044238 | S3 — Broken XOR Encryption | Medium | 6.2 |
| CAN-2026-2044239 | S4 — Unauthenticated Info Disclosure | Medium | 6.5 |
| CAN-2026-2044240 | S5 — Hardcoded AES Keys | Medium | 6.5 |
| CAN-2026-2044241 | S6 — Admin Endpoint + No Rate Limit | Medium | 4.6 |
| CAN-2026-2044242 | S7 — HTTPS Disabled | Medium | 4.3 |

## Disclosure rationale

**Why full disclosure without vendor coordination window?**

1. FiberHome has no publicly known security contact (PSIRT, security@ email,
   or bug bounty program).
2. Previous attempts by other researchers to contact FiberHome were
   unsuccessful (Pierre Kim 2021, SecuriTeam 2017).
3. The cryptographic weaknesses (XOR constant 9527, AES key
   "ABCDEFGHIJKLMNOP") have been publicly documented on GitHub since at
   least 2020 by independent researchers for related FiberHome models
   (HG6245D, HG6145F1).
4. The firmware (RP2952, compiled 2022-05-31) has not been updated despite
   years of known vulnerabilities in related models.
5. End users cannot mitigate the vulnerabilities — they require firmware
   updates that only the vendor or ISP can provide.

The repository includes documentation aimed at raising awareness among
affected ISPs and enabling them to push for firmware updates from FiberHome.

## Related CVEs (other FiberHome models)

- **HG6245D** (Pierre Kim, 2021): CVE-2021-27141 to CVE-2021-27291
  (~30 CVEs, including hardcoded XOR key for config encryption)
- **HG6145F1**: CVE-2025-63353 (predictable WiFi password)
- **AN5506-04-F / AN5506-01A**: CVE-2025-1614, CVE-2025-1615, CVE-2025-1616
- **HG6245D / AN5506-04-F**: CVE-2021-4464 (stack buffer overflow)

The same XOR constant (9527) and AES key ("ABCDEFGHIJKLMNOP") are
confirmed across all tested models, suggesting a shared SDK-level
implementation.
