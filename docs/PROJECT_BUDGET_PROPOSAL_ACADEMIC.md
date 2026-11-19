# ACADEMIC PROJECT GRANT & BUDGET PROPOSAL

## Project Title:
**Smart E-Voting: An Offline-Capable, Tamper-Evident Cyber-Physical Voting System with Biometric Authentication, Cryptographic Mix-Net Anonymity, and Keyed Hash-Chained Audit Ledger**

---

| **Document Type:** | Academic Project Grant & Budget Request Proposal |
|:---|:---|
| **Author / Student Investigator:** | Shaiful Islam (Project Lead / Developer) |
| **Department:** | Department of Computer Science & Engineering (CSE) |
| **Target Audience:** | Academic Supervisor, Project Review Committee, Department Head |
| **Project Repository:** | `smart-evoting` (Firmware, Cryptographic Backend, Audit Tools) |
| **Proposal Category:** | Hardware-Software Co-Design, Cyber-Physical Systems, Applied Cryptography |
| **Requested Budget:** | **BDT 18,500 (~$165 USD)** *(Recommended 3-Booth Lab Testbed & VVPAT Prototype)* |
| **Minimum Feasible Budget:** | **BDT 5,200 (~$46 USD)** *(Single Physical Terminal Prototype Kit)* |
| **Date:** | Academic Session 2024–2026 |

---

## 1. Executive Summary

Electronic voting has emerged as a critical global challenge at the intersection of cybersecurity, embedded engineering, and public trust. Traditional paper ballot elections in emerging democracies are plagued by ballot-box stuffing, violent booth capturing, subjective manual counting disputes, and exorbitant logistical expenses. Conversely, existing commercial Electronic Voting Machines (EVMs)—such as those deployed across South Asia—are widely criticized by political stakeholders, civil society, and academics as opaque "black boxes" lacking independent mathematical verifiability, while costing between **BDT 150,000 to BDT 220,000 ($1,350–$1,950)** per unit. Meanwhile, modern blockchain-based voting schemes impose recurring cryptocurrency gas fees and require uninterrupted high-speed internet, making them unfeasible for rural and power-constrained voting precincts.

This project introduces **Smart E-Voting**, a patentable, low-cost, offline-capable cyber-physical voting architecture. By combining off-the-shelf microcontrollers (**ESP32**) and optical biometric sensors (**R307**) with an edge-deployed cryptographic backend (**Python Flask & SQLite WAL**), the system achieves:
1. **Biometric Voter Authentication** (eliminating ghost and proxy voting).
2. **Coercion-Defense Grace Window** (a physical 15-second cancellation button preventing forced voting).
3. **Cryptographic Mix-Net Ballot Secrecy** (provable anonymity via in-memory shuffle pools and timestamp coarsening).
4. **Tamper-Evident HMAC-SHA256 Keyed Audit Ledger** (providing blockchain-grade mathematical immutability and instant fraud detection without cloud or gas fees).

To transition this project from its current working software/hardware prototype into an **academically verified, multi-node lab testbed with a Voter-Verified Paper Audit Trail (VVPAT) and custom PCB fabrication**, institutional funding is formally requested. This document outlines the project's critical importance, practical problems solved, real-world impact, future research roadmap, and a granular, itemized budget request.

---

## 2. Project Importance & Academic Significance

### 2.1 The Crisis of Electoral Integrity
Democracy relies fundamentally on electoral legitimacy. When citizens and candidates doubt election integrity, political instability, economic stagnation, and civil unrest follow. Paper ballots are physically vulnerable, while proprietary EVMs fail to provide mathematical proof that recorded tallies match voter intent.

### 2.2 Bridging the Trilemma of Electronic Voting
In academic literature, secure electronic voting must satisfy three conflicting goals:
1. **Universal Verifiability:** Anyone can verify that all votes were counted correctly without trusting the election administrator.
2. **Individual Ballot Secrecy:** No one (not even the system administrator or government) can determine how a specific voter voted.
3. **Coercion Resistance:** A voter cannot prove to a coercer (or vote-buyer) which candidate they selected.

Most academic proposals attempt to solve this via heavy zero-knowledge proofs (ZKP) on public blockchains (e.g., Ethereum), which fail in practical deployment due to high transaction costs, network latency, and voter de-anonymization via wallet clustering. **This project solves this trilemma on an offline local edge network**, providing mathematical proof of non-tampering using a keyed hash-chain ledger while maintaining absolute ballot secrecy via in-memory mix-net shuffling.

### 2.3 Economic & National Relevance
At a cost of **under BDT 3,500 ($30)** per voting terminal, this system represents less than **2% of the cost of commercial EVMs**. This empowers universities, colleges, professional associations, and municipal bodies to conduct completely transparent, zero-fraud elections at negligible expense.

---

## 3. Practical Problems Solved by the Smart E-Voting System

| Real-World Problem in Elections | Existing Flaw in Traditional EVM / Paper | Smart E-Voting Engineered Solution |
|:---|:---|:---|
| **1. Ghost & Proxy Voting (ভুয়া ও জাল ভোট)** | Anyone holding another person's voter slip or paper ID can cast a fraudulent vote if polling agents collude. | **Hardware Biometric Fingerprint (R307):** Physical voting is strictly gated by a 500 DPI optical biometric scan. The ballot terminal only unlocks if the minutiae matches an enrolled voter template in the encrypted database. |
| **2. Booth Capturing & Forced Voting (ভোটকক্ষে জোরপূর্বক ভোটদান)** | Musclemen or coercers stand inside the booth and force the voter to press a specific candidate's button. | **15-Second Coercion-Defense Window:** Once a candidate is selected, a 15-second grace window begins. Pressing the dedicated physical **CANCEL** button aborts the session, purges the temporary ballot token from server RAM, and leaves no vote recorded. |
| **3. Insider Database Rigging & Tampering (ফলাফল বা ডেটাবেজ পরিবর্তন)** | Database administrators or corrupt officials can alter database counts, delete rows, or inject artificial votes. | **HMAC-SHA256 Keyed Hash-Chained Ledger:** Every event is cryptographically linked to the previous row's digest using a server secret key. An external detached signature anchor (`ledger_anchor.sig`) seals the tail. Any manual modification breaks the chain and is detected instantly by `verify_ledger.py`. |
| **4. De-Anonymization via Timing Analysis (ভোটারের পরিচয় ফাঁস)** | Even if voter IDs are excluded from the vote table, matching the exact timestamp of voter entry with vote creation reveals who voted for whom. | **Cryptographic Mix-Net Buffer & Coarse Date:** Votes are not directly inserted upon casting; they enter an in-memory shuffle buffer. Timestamps are coarsened to `YYYY-MM-DD` (stripping hours, minutes, and seconds), completely decoupling voter identity from candidate choices. |
| **5. Network Sniffing & Rogue Device Attacks (প্যাকেট স্নিফিং ও ভুয়া টার্মিনাল)** | Unencrypted Wi-Fi or serial communication allows attackers to intercept vote packets or inject unauthorized votes. | **Local TLS/HTTPS Transit & SHA-256 Device Tokens:** Communications between ESP32 terminals and the Flask server are encrypted over TLS. Each terminal must provide a pre-authorized SHA-256 hashed device token (`X-Device-Token`) in HTTP headers. |
| **6. Prohibitive Capital & Operational Costs (অতিরিক্ত খরচ)** | Traditional EVMs cost ৳1.5–2.0 Lakh per unit, and blockchain systems require recurring gas fees and high-end servers. | **Ultra-Low Cost COTS IoT Architecture:** Built with off-the-shelf ESP32, standard SPI TFT displays, and open-source Python, achieving complete zero-cloud operational cost. |

---

## 4. Real-World Societal & Institutional Impact

1. **Campus & University Democratic Governance:**
   - Perfect immediate application for University Central Student Union (e.g., DUCSU, RUCSU, CUCSU) elections, hall council elections, teacher association polls, and student club elections.
   - Eliminates mistrust, vote boycotts, and election violence on campus through instant mathematical verification.
2. **Economic Viability for Developing Nations:**
   - Eliminates millions of BDT spent on paper ballot printing, watermarked ballot paper procurement, steel ballot box manufacturing, armed transport, and manual counting manpower.
   - Operates on rechargeable USB power banks (consuming < 2W of power), making it 100% resilient against electrical grid failures in rural polling centers.
3. **Instant, Certified, Tamper-Evident Reporting:**
   - Produces official, certified election result summaries via an integrated ReportLab PDF engine within 10 seconds of election closure, complete with candidate rankings, turnout statistics, and cryptographic ledger verification seals.
4. **Environmental Sustainability:**
   - Entirely paperless, non-toxic, and reusable across hundreds of election cycles over multiple decades.

---

## 5. Future Research & Development Roadmap

While the software stack and single-unit prototype are fully operational, university funding will enable advanced academic research and engineering enhancements:

```
[ Current State: Working Single Prototype ]
                     │
                     ▼
[ Phase 1: Hardware Hardening & VVPAT Thermal Printer Integration ]
  • Integration of a high-speed mini thermal receipt printer behind a sealed acrylic window.
  • Voter visually inspects the printed slip for 7 seconds before it automatically cuts into a locked ballot box.
                     │
                     ▼
[ Phase 2: Custom Multi-Layer PCB Fabrication (KiCAD) ]
  • Eliminates messy breadboards and loose Dupont jumper wires.
  • Custom industrial PCB with ESD protection, hardware tamper micro-switches, and reverse-polarity protection.
                     │
                     ▼
[ Phase 3: Dual-Factor Smart ID / RFID Authentication ]
  • PN532 NFC / RC522 RFID reader integration for scanning student ID cards or National Smart NID cards.
  • Dual-factor authentication: "Something you have" (Smart Card) + "Something you are" (Biometric Minutiae).
                     │
                     ▼
[ Phase 4: Multi-Authority Threshold Cryptography & Zero-Knowledge Proofs ]
  • Implementation of Paillier additive homomorphic encryption: tallying votes in their encrypted state.
  • Shamir's Secret Sharing: Requiring k-of-n independent keys (e.g., Opposition Agent, Ruling Party Agent, Election Officer) to decrypt final tallies.
```

---

## 6. Comprehensive Itemized Budget & Funding Request

To ensure fiscal responsibility and flexibility, three tiered budget options are submitted for review:

### 6.1 Tiered Budget Summary Table

| Budget Tier | Target Scope & Deliverables | Estimated Cost (BDT) | Estimated Cost (USD) | Recommendation Status |
|:---|:---|:---:|:---:|:---|
| **Tier 1: Core Single-Booth Prototype** | 1x Hardware EVM Terminal, basic sensors, power & enclosure. | **৳ 5,200** | **$ 46.00** | *Minimum Feasible* |
| **Tier 2: Multi-Node Lab Testbed + VVPAT + PCB** | **3x EVM Nodes, VVPAT Thermal Printer, Custom PCB, Acrylic Booths.** | **৳ 18,500** | **$ 165.00** | ⭐ **RECOMMENDED** |
| **Tier 3: Advanced Pilot & RFID Research Suite** | 3x Nodes, VVPAT, RFID Smart Cards, Dedicated Edge Server, Battery Pack. | **৳ 32,000** | **$ 285.00** | *Full Production Pilot* |

---

### 6.2 Detailed Bill of Materials (BOM) — Recommended Tier 2 Budget (৳ 18,500)

The **Recommended Tier 2 Budget** establishes a multi-terminal concurrent voting laboratory testbed to rigorously stress-test the mix-net shuffle buffer, SQLite WAL concurrent write locks, and network throughput under simultaneous voting loads:

| # | Item & Description | Specification / Model | Unit Qty | Unit Price (BDT) | Total (BDT) | Technical Justification | Sourcing / Vendor |
|---|-------------------|-----------------------|:---:|:---:|:---:|---|---|
| **1** | **ESP32 Microcontroller Boards** | ESP32-WROOM-32 (38-pin DevKit V1) | 3 | ৳ 500 | ৳ 1,500 | Core MCU for 3 concurrent polling terminals running firmware FSM and TLS client. | Local TechShop / Daraz |
| **2** | **Optical Biometric Fingerprint Modules** | R307 / AS608 Optical Sensor (500 DPI) | 3 | ৳ 950 | ৳ 2,850 | Biometric hardware authentication for 3 booths. | TechShopBD / Dhaka |
| **3** | **SPI Color TFT LCD Displays with Touch** | 2.8" ILI9341 320x240 with XPT2046 SPI Touch | 3 | ৳ 850 | ৳ 2,550 | Interactive candidate selection and visual feedback screen. | Local Electronics / Daraz |
| **4** | **Mini Embedded Thermal Receipt Printer** | 58mm TTL/RS232 Serial Thermal Printer (VVPAT) | 1 | ৳ 2,800 | ৳ 2,800 | Voter-Verified Paper Audit Trail (VVPAT) research module. | TechShopBD / Daraz |
| **5** | **Custom PCB Fabrication & Assembly** | 2-Layer Custom FR4 PCB (KiCAD Design, 5 pcs) | 1 set | ৳ 2,200 | ৳ 2,200 | Replaces fragile breadboards with industrial-grade soldered circuit boards. | JLCPCB / Local PCB Maker |
| **6** | **Tactile Switches, Buzzers & Passive Parts** | Heavy-duty 12x12mm pushbuttons, buzzers, LEDs | 1 lot | ৳ 600 | ৳ 600 | Candidate voting, confirmation, and cancellation buttons. | Stadium / Nawabpur Market |
| **7** | **Acrylic Voting Booth Enclosures & Panels** | 3mm Laser-cut frosted acrylic booths with privacy hoods | 3 | ৳ 800 | ৳ 2,400 | Professional, tamper-evident physical voting enclosures for lab demo. | Local Laser Cutting Studio |
| **8** | **Regulated Power Delivery & Battery Backup** | 5V 3A Multi-port USB Power Station + Power Bank | 1 set | ৳ 1,400 | ৳ 1,400 | Clean DC power delivery and offline power failure mitigation. | Universal Electronics |
| **9** | **Prototyping Wires, Connectors & Thermal Paper** | JST-XH connectors, shielded ribbon cable, 5x paper rolls | 1 lot | ৳ 700 | ৳ 700 | Inter-modular wiring, VVPAT audit trail rolls, and mounting hardware. | Local Market |
| **10**| **Contingency & Component Replacements (8%)** | Spare ESP32, backup sensors, passive components | 1 lot | ৳ 1,500 | ৳ 1,500 | Safeguard against bench ESD damage, component defects, and testing wear. | Reserve Fund |
| **TOTAL** | **Comprehensive Academic Research Grant** | **3x Booths + VVPAT + Custom PCB + Enclosures** | **-** | **-** | **৳ 18,500** | **Full Multi-Terminal Research Testbed** |

---

## 7. Project Milestones, Work Plan & Timeline

The proposed research will be executed over an **8-week structured engineering cycle**:

| Phase | Duration | Core Engineering Activities & Deliverables | Milestone Verifier |
|:---|:---:|---|---|
| **Phase 1: Hardware Procurement & Bench Testing** | Week 1–2 | • Procure ESP32 boards, R307 sensors, and TFT screens.<br>• Flash base firmware and calibrate biometric recognition thresholds.<br>• Verify UART HardwareSerial2 communication. | 3 standalone breadboard units passing hardware self-test diagnostics. |
| **Phase 2: Multi-Terminal Network Integration** | Week 3–4 | • Connect 3 terminals simultaneously to local Flask server over TLS.<br>• Stress-test SQLite WAL concurrent write locking.<br>• Verify in-memory mix-net shuffle buffer under concurrent load. | `check_consistency.py` confirms zero race conditions under 100 concurrent mock votes. |
| **Phase 3: VVPAT Thermal Printer & PCB Fabrication** | Week 5–6 | • Integrate 58mm mini thermal printer with ESP32 serial stream.<br>• Finalize KiCAD PCB schematic and manufacture 2-layer PCBs.<br>• Solder components into permanent industrial enclosures. | Working VVPAT paper slip drop mechanism and clean PCB assembly. |
| **Phase 4: Full Security Audit, Mock Election & Report** | Week 7–8 | • Conduct end-to-end simulated election with university students.<br>• Execute `verify_ledger.py` live to demonstrate tamper detection.<br>• Draft academic research paper and thesis project documentation. | Fully documented thesis report, conference submission draft, and certified video demo. |

---

## 8. Return on Investment (ROI) for the University & Department

Investing in this project provides direct, tangible returns to the department and faculty:

1. **High-Impact Academic Publication:**
   - The integration of offline keyed hash-chained audit ledgers with mix-net shuffle pools on low-cost IoT nodes offers original academic novelty suitable for submission to **IEEE, ACM, or Springer conferences/journals** in Cyber-Physical Systems and Applied Cryptography.
2. **Permanent Departmental Laboratory Asset:**
   - The completed 3-booth testbed remains the property of the department, serving as a reusable experimental bench for future research in embedded security, cryptography, and IoT networking.
3. **National Competitions & Innovation Awards:**
   - Highly competitive candidate for the **National ICT Awards, BASIS National ICT Awards, and university capstone showcases**, bringing prestige and visibility to the university and supervisor.
4. **Real Campus Utility:**
   - Can be directly deployed to conduct university-wide club, departmental, and student council elections, eliminating administrative disputes.

---

## 9. Conclusion & Request for Approval

The **Smart E-Voting System** represents an engineering breakthrough: proving that robust, mathematically tamper-evident, coercion-resistant elections do not require multimillion-taka proprietary equipment or expensive cloud infrastructure. The underlying software, cryptographic core, and initial single-unit hardware have already been built and rigorously validated.

A modest grant of **BDT 18,500 (or minimum BDT 5,200)** will allow the student research team to build a multi-node physical testbed, integrate an automated VVPAT paper audit trail, fabricate custom PCBs, and submit a high-impact research publication under the supervisor's name.

Your positive consideration and formal financial approval of this proposal are respectfully requested.

---

### Formal Endorsement & Approval Sign-Off

```
Submitted By:                                  Recommended & Approved By:

_____________________________________          _____________________________________
Shaiful Islam                                  [Supervisor / Professor Name]
Student Investigator / Project Lead            Project Supervisor & Evaluator
Department of Computer Science & Engineering   Department of Computer Science & Engineering
Date: _______________________________          Date: _______________________________
```
