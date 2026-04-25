# LLDP-Secure: Cryptographically Verified & Behavior-Aware Network Discovery Protocol
## Kapsamlı Tasarım Dökümanı

---

## İÇİNDEKİLER
1. [Proje Hedefi & Executive Summary](#1-proje-hedefi--executive-summary)
2. [Threat Model (Tehdit Analizi)](#2-threat-model-tehdit-analizi)
3. [Sistem Mimarisi](#3-sistem-mimarisi)
4. [PKI (Anahtar Yönetim Altyapısı)](#4-pki-anahtar-yönetim-altyapısı)
5. [LLDP-Secure Protocol Tasarımı](#5-lldp-secure-protocol-tasarımı)
6. [TLV (Type-Length-Value) Packet Format](#6-tlv-type-length-value-packet-format)
7. [Signature & Verification Flow](#7-signature--verification-flow)
8. [Anomaly Detection Engine](#8-anomaly-detection-engine)
9. [Topology Validation Engine](#9-topology-validation-engine)
10. [Control Plane Protection (CoPP)](#10-control-plane-protection-copp)
11. [Implementation Strategy (Adım-Adım)](#11-implementation-strategy-adım-adım)
12. [Attack Senaryoları & Nasıl Yakalanır](#12-attack-senaryoları--nasıl-yakalanır)
13. [Operasyonel Runbook](#13-operasyonel-runbook)

---

## 1. PROJE HEDEFI & EXECUTIVE SUMMARY

### Hedef
LLDP protokolünün güvenlik açıklarını kapatarak:
- **Spoofing** saldırılarını önlemek
- **Topology poisoning** engellemek  
- **Insider threats** algılamak
- **Legacy cihazları** izole etmek
- Operasyonda çalışabilir bir sistem sağlamak

### Temel Felsefe
```
"LLDP'ye kimlik doğrulama + imza + zeka katı ekle"

LLDP (Plain)           LLDP-Secure
─────────────          ───────────
Taşırım bilgi          + Kimim (sertifika)
Saldırıya açık         + İmzam (ECDSA)
Güvenilmiyor           + Geçmiş kaydım (behavior)
DoS riski              + Rate limit (CoPP)
                       + Topoloji kontrol
                       + Anomaly detection
```

### Başarı Kriterleri
- [ ] PKI tabanlı LLDP signing
- [ ] Signature verification otomasyonu
- [ ] Anomaly detection < 30 saniye latency
- [ ] Topology poisoning detection rate > 95%
- [ ] Operational overhead < 5% CPU
- [ ] Legacy device isolation
- [ ] Complete audit trail

---

## 2. THREAT MODEL (TEHDIT ANALIZI)

### 2.1 Saldırı Senaryoları

#### A) LLDP Spoofing (Kimlik taklidi)
```
Saldırgan eylem:
Attacker PC:
├─ Fake LLDP paketi oluştur
├─ "Cisco-Switch-Core" gibi gözükecek şekilde
└─ Ağa yayınla → Topoloji haritası karışır

Sonuç:
- Network management sistem yanlış topoloji görüyor
- Inventory yanlış
- Performance analytics hatalı

Nasıl Yakalanır (LLDP-Secure):
✓ PKI sertifikası kontrol → unknown cihaz reject
✓ Anomaly: yeni cihaz birdenbire ortaya çıkış
```

#### B) Topology Poisoning
```
Saldırgan eylem:
Legitimate ama compromised switch'ten:
├─ "Port A → Core Switch port X'e bağlı" mesajı
├─ Ama aslında Port A → Distribution Switch'e bağlı
└─ BGP'de yol değişikliği → ağ trafiği saldırganın üzerinden geçer

Sonuç:
- Silent man-in-the-middle
- Veri sızması
- Network rerouting

Nasıl Yakalanır (LLDP-Secure):
✓ Topoloji validator: bir port 2 farklı komşu mu bağıyor?
✓ Layer-3 doğrulama: BGP komşuluğu LLDP ile match ediyor mu?
✓ Behavior: aynı cihazdan birden topoloji değişimleri
```

#### C) Replay Attack (Eski paketleri tekrar gönderme)
```
Saldırgan eylem:
Sniff ile eski ama valid LLDP paketini yakala
Aynı paketi tekrar gönder (signed/intact durumda)

Scenario:
├─ Port kapatılmış
├─ Ama attacker eski LLDP'yi tekrar yayınlıyor
└─ Management system yine "port aktif" sanıyor

Nasıl Yakalanır (LLDP-Secure):
✓ Sequence number window: eski seq reject
✓ Timestamp: 30s eski paket reject
```

#### D) Insider Threat (İçeriden tehdit)
```
Saldırgan eylem:
Yetkili network admin ama malicious:
├─ Valid certificate'si var (she's trusted)
├─ Switch'i compromise ediyor
├─ Valid signed LLDP gönderiyor ama fake topoloji
└─ Signature kontrol geçiyor ama saldırılı içerik

Sonuç:
- Kriptografi başarılı
- Ama veri yanlış

Nasıl Yakalanır (LLDP-Secure):
✓ Behavioral Trust Score:
  - Bu cihazdan normal mi bu mesaj?
  - Frequency normal mı?
  - TLV pattern alışılageldiği gibi mi?
✓ Topoloji validator: çelişki tespit
```

#### E) Control Plane DoS
```
Saldırgan eylem:
LLDP paketlerini saniye başına 10000 gönder
Switch CPU'su LLDP processing'e bağlanır
→ Routing, Spanning Tree, Management protokolleri yanıt vermez

Nasıl Yakalanır (LLDP-Secure):
✓ CoPP: LLDP'ye max 100 pps rate limit
✓ Low-priority queue'ya al
```

#### F) Information Disclosure
```
Saldırgan eylem:
Plain LLDP → Serial number, IOS version, IP management, location
→ Saldırgan ağ inventory'i toplar

Sonuç:
- Version-specific exploit'ler planlanır
- Social engineering hedefleri bulunur

Nasıl Yakalanır (LLDP-Secure):
✓ TLV Whitelist: sadece gerekli bilgiler
✓ Link encryption: LLDP'yi eavesdropping'ten koru
```

### 2.2 Risk Matrix

```
┌─────────────────────┬──────────┬──────────┬───────────────┐
│ Saldırı Tipi        │ Olasılık │ Impact   │ Mitigasyon    │
├─────────────────────┼──────────┼──────────┼───────────────┤
│ Spoofing            │ Yüksek   │ Yüksek   │ PKI + Anomaly │
│ Topology Poisoning  │ Yüksek   │ Kritik   │ Validation    │
│ Replay              │ Orta     │ Orta     │ Seq+Timestamp │
│ Insider Threat      │ Düşük    │ Kritik   │ Behavior      │
│ Control Plane DoS   │ Yüksek   │ Yüksek   │ CoPP          │
│ Info Disclosure     │ Çok Yüksek│ Orta     │ TLV Filter    │
└─────────────────────┴──────────┴──────────┴───────────────┘
```

---

## 3. SISTEM MİMARİSİ

### 3.1 High-Level Architecture

```
┌────────────────────────────────────────────────────────────┐
│                    NETWORK MANAGEMENT PLANE                │
│  ┌──────────────────┐  ┌──────────────────┐                │
│  │ Anomaly Detection│  │ Topology Validator│                │
│  │     Engine       │  │     Engine        │                │
│  └──────────────────┘  └──────────────────┘                │
│           ▲                       ▲                         │
└───────────┼───────────────────────┼─────────────────────────┘
            │                       │
            │ Alerts & Decisions    │
            │                       │
┌───────────┼───────────────────────┼─────────────────────────┐
│           │                       │    CONTROL PLANE        │
│  ┌────────▼───────────┐  ┌────────▼───────────┐            │
│  │  Policy Engine     │  │  CoPP Controller   │            │
│  │ (Allow/Deny/Rate) │  │ (Rate Limiting)    │            │
│  └────────────────────┘  └────────────────────┘            │
│                                                             │
└──────────────────────────────────────────────────────────────┘
                             ▲
                             │ LLDP-Secure
                             │ (Signed + Sequenced)
                             │
        ┌────────────────────┼────────────────────┐
        │                    │                    │
   ┌────▼────┐          ┌────▼────┐         ┌────▼────┐
   │ Switch A │          │ Switch B │        │ Switch C │
   │ (Strict) │          │(Compatible)      │ (Legacy) │
   └──────────┘          └──────────┘        └──────────┘
      ✓ PKI                ✓ PKI            ❌ Plain LLDP
      ✓ Signed            ◐ Signed          ⚠️ Monitored
      ✓ Full trust        ⚠️ Medium trust   🔴 Isolated
```

### 3.2 3-Mode Architecture

#### Mode 1: STRICT (Production Critical)
```
Device Type: Core switches, Security-sensitive
Requirements:
├─ ECDSA signed LLDP only
├─ Valid PKI certificate mandatory
├─ Full anomaly detection
├─ Topology validation active
├─ TTL check (LLDP TTL > 128)
└─ Failed verification = DROP + ALERT

Trust Level: ★★★★★
```

#### Mode 2: COMPATIBLE (Mixed Environment)
```
Device Type: Mid-tier switches, newer IoT
Requirements:
├─ Signed LLDP preferred
├─ Fallback to HMAC-SHA256 allowed
├─ Certificate OR MAC whitelist
├─ Anomaly detection enhanced
└─ Failed = QUARANTINE (isolated segment)

Trust Level: ★★★☆☆
```

#### Mode 3: LEGACY (Isolated Monitoring)
```
Device Type: Old hardware, unsupported vendors
Requirements:
├─ Plain LLDP only
├─ No signing capability
├─ Capture + analysis mode only
├─ Network decisions NOT based on this data
└─ Full isolation (separate VLAN)

Trust Level: ★☆☆☆☆
```

---

## 4. PKI (ANAHTAR YÖNETİM ALTYAPISI)

### 4.1 PKI Hiyerarşisi

```
┌─────────────────────────────────────┐
│         Root CA (Network Admin)     │
│  Valid: 10 years                    │
│  Key: RSA-4096 (offline)            │
│  CN: "NetworkRootCA"                │
└─────────────┬───────────────────────┘
              │
              ├─────────────────────┬───────────────────┐
              │                     │                   │
     ┌────────▼────────┐   ┌────────▼────────┐   ┌──────▼──────┐
     │ Intermediate CA │   │ Intermediate CA │   │    CRL      │
     │   (Infrastructure)  │    (Vendors)    │   │ Distribution│
     │ Valid: 5 years  │   │ Valid: 3 years  │   │   Point     │
     │ Key: RSA-2048   │   │ Key: RSA-2048   │   └─────────────┘
     └────────┬────────┘   └────────┬────────┘
              │                     │
        ┌─────┴─────┬──────┐   ┌────┴──────┬──────┐
        │            │      │   │           │      │
   ┌────▼──┐  ┌─────▼──┐ ┌──▼───┐ ┌──────▼──┐ ┌──▼──┐
   │Switch │  │Router  │ │  AP  │ │ Cisco   │ │ HP  │
   │Certs  │  │Certs   │ │ Certs│ │ Certs   │ │Certs│
   │(1 yr) │  │ (1 yr) │ │(1yr) │ │  (1yr)  │ │(1yr)│
   └───────┘  └────────┘ └──────┘ └─────────┘ └─────┘
```

### 4.2 Sertifika Yapısı

#### Root CA Certificate
```
Certificate:
    Subject: CN=NetworkRootCA, O=YourOrg, C=TR
    Issuer: self-signed
    Valid: 2026-04-19 to 2036-04-19
    Key: RSA 4096
    Signature: SHA-256
    Serial: 1
    
Key Usage:
    Certificate Sign ✓
    CRL Sign ✓
    Digital Signature ✗
```

#### Intermediate CA (Infrastructure)
```
Certificate:
    Subject: CN=Infrastructure-CA, O=YourOrg, C=TR
    Issuer: NetworkRootCA
    Valid: 2026-04-19 to 2031-04-19
    Key: RSA 2048
    
Key Usage:
    Certificate Sign ✓
    Digital Signature ✓
    
Constraints:
    Path Length: 0 (no further CAs)
```

#### Device Leaf Certificate (Switch)
```
Certificate:
    Subject: CN=switch-core-01, O=YourOrg, C=TR
    Issuer: Infrastructure-CA
    Valid: 2026-04-19 to 2027-04-19 (1 year)
    Key: ECDSA P-256
    Serial: 1001
    
altName:
    DNS: switch-core-01.internal.network
    IP: 10.0.0.1
    MAC: 00:1A:2B:3C:4D:5E
    
Key Usage:
    Digital Signature ✓
    Key Encipherment ✗
    
Extended Key Usage:
    LLDP-Signing (custom OID 1.3.6.1.4.1.9999.1.1)
```

### 4.3 Anahtar Döngüsü (Key Rotation)

```
Timeline:
├─ Cert created: Jan 1
├─ Month 6: New cert issued, old cert overlaps
├─ Transition: Both certs accepted for 30 days
├─ Month 7: Old cert revoked
│            Old private key deleted
│            CRL updated
└─ Month 12: Original cert expires

Rotation Process:
Step 1: Generate new key pair
Step 2: Submit CSR (Certificate Signing Request)
Step 3: Intermediate CA signs
Step 4: Deploy new cert (both keys on device)
Step 5: Test (both certs working)
Step 6: After 30 days, switch to new key
Step 7: Revoke old certificate
Step 8: Update CRL
```

### 4.4 Certificate Revocation List (CRL)

```
CRL Distribution:
├─ Publish to LDAP server
├─ HTTP endpoint: https://ca.network.local/crl.pem
├─ Update frequency: Daily
├─ Cache TTL: 24 hours
│
Revocation Reasons:
├─ Key Compromise
├─ CA Compromise
├─ Affiliation Changed
├─ Superseded
├─ Cessation of Operation
└─ Certificate Hold
```

---

## 5. LLDP-SECURE PROTOCOL TASARIMI

### 5.1 Protokol Genel Bakış

```
Standard LLDP:
┌─────────────────────────────┐
│ Destination MAC             │
│ Source MAC                  │
│ EtherType: 0x88CC           │
│─────────────────────────────│
│ LLDP Data Unit (LLU)        │
│ ├─ TLV Type-Length-Value    │
│ ├─ TLV Type-Length-Value    │
│ └─ ...                      │
└─────────────────────────────┘

LLDP-Secure:
┌─────────────────────────────┐
│ Destination MAC             │
│ Source MAC                  │
│ EtherType: 0x88CC           │
│─────────────────────────────│
│ LLDP Data Unit (LLU)        │
│ ├─ Core TLVs (Device ID...) │
│ ├─ Signature TLV            │◄─── NEW
│ ├─ Certificate TLV          │◄─── NEW
│ ├─ Sequence TLV             │◄─── NEW
│ ├─ Timestamp TLV            │◄─── NEW
│ ├─ TrustScore TLV (optional)│◄─── NEW
│ └─ End of LLDPDU            │
└─────────────────────────────┘
```

### 5.2 Protocol State Machine

```
LLDP Packet Arrival
        │
        ▼
   ┌────────────┐
   │ Format OK? │
   └─┬──────┬──┘
     │      └──→ ❌ DROP (malformed)
     ▼
   ┌────────────────────┐
   │ Signature Present? │
   └─┬──────────┬───────┘
     │          └──→ 📋 FALLBACK (Mode 2: try HMAC)
     ▼                    │
  ┌─────────────┐         │
  │ Cert Check  │         │
  │ (CRL+chain) │         │
  └─┬─────────┬─┘         │
    │         └──────→ ❌ DROP (invalid cert)
    ▼                 │
  ┌────────────────┐  │
  │ Signature Verify │  │
  │ (ECDSA)        │  │
  └─┬────────────┬─┘  │
    │            └──────→ ❌ DROP (bad sig)
    ▼                  │
  ┌──────────────┐     │
  │ Seq+TTL Check│     │
  │ Replay test  │     │
  └─┬──────────┬─┘     │
    │          └────→ ❌ DROP (replay/old)
    ▼              │
  ┌──────────────┐ │
  │ TLV Parse    │ │
  │ Whitelist    │ │
  └─┬───────┬───┘ │
    │       └──────→ ❌ DROP (unauthorized TLV)
    ▼
  ┌────────────────────┐
  │ ACCEPT             │
  │ Send to Anomaly    │
  │ Detection + Topo   │
  │ Validation         │
  └─┬──────────────────┘
    │
    ▼
  ┌────────────────────┐
  │ Behavioral Trust   │
  │ Score Update       │
  └────────────────────┘
```

---

## 6. TLV (TYPE-LENGTH-VALUE) PACKET FORMAT

### 6.1 TLV Yapısı

Standard LLDP TLV:
```
0              7        9              15
├──────────────┼────────┼──────────────┤
│  Type (7 bits) │ Length (9 bits)    │ (16 bits)
└──────────────┴────────┴──────────────┘
│
└─→ Value (0-511 bytes)
```

### 6.2 Yeni LLDP-Secure TLVs

#### TLV 1: Signature TLV (Type 127, Subtype 10)
```
Byte Layout:
┌───┬───┬───────────────────────┬─────────────────────┐
│ T │   Length          │ OUI (3B)  │ SubType │ Signature  │
│127│ (variable)        │ 0x000000  │    10   │ (256 bytes)│
└───┴───┴───────────────────────┴─────────────────────┘

Details:
├─ Type: 127 (Organizationally Specific)
├─ Length: 263 bytes (3 + 1 + 256 + 2 for checksum)
├─ OUI: 0x000000 (LLDP standard, us registering)
├─ SubType: 10 (LLDP-Secure Signature)
├─ Algorithm: ECDSA P-256
├─ Signature: 256 bytes (r||s format)
└─ Timestamp: appended for replay detection

Pseudocode:
algorithm = ECDSA_P256
message = all TLVs except this one
sig = ECDSA_Sign(message, private_key)
tlv_value = sig[0:256]
```

#### TLV 2: Certificate TLV (Type 127, Subtype 11)
```
Byte Layout:
┌───┬───────────┬──────┬──────────────┐
│127│ Length    │ OUI  │SubT│ Cert Len │
│   │           │0x... │ 11 │  (2B)    │
└───┴───────────┴──────┴──────────────┘
    │
    └─→ X.509 Certificate (ASN.1 DER)

Details:
├─ Type: 127 (Org-specific)
├─ SubType: 11 (LLDP-Secure Certificate)
├─ Cert Format: X.509 DER (ASN.1)
├─ Max Size: 2048 bytes (for practical MTU)
├─ If longer: include chain reference + fetch via LDAP/HTTP
│
Options:
├─ Full certificate inline (< 2KB)
├─ Certificate reference (DN + URL)
└─ Hash of certificate (verify against known store)
```

#### TLV 3: Sequence Number TLV (Type 127, Subtype 12)
```
Byte Layout:
┌───┬───┬──────┬──────────────┐
│127│Len│ OUI  │Sub│  Sequence  │
│   │   │0x... │12 │  (4 bytes) │
└───┴───┴──────┴──────────────┘

Details:
├─ Type: 127
├─ SubType: 12 (Sequence Number)
├─ Sequence: 32-bit counter
├─ Per Device: unique, incrementing
├─ Reset on: 802.1X session restart, device reboot
│
Window Logic:
├─ Receiver stores: last_seq
├─ Window size: 50
├─ Acceptance: last_seq < incoming_seq ≤ (last_seq + 50)
│
Why not simple increment?
├─ Handles out-of-order LLDP frames
├─ Tolerates some packet loss
├─ Like TCP sliding window
```

#### TLV 4: Timestamp TLV (Type 127, Subtype 13)
```
Byte Layout:
┌───┬───┬──────┬──────┬────────────────────┐
│127│Len│ OUI  │Sub│ Validity │ Timestamp │
│   │   │0x... │13 │  Window  │  (8 bytes)│
│   │   │      │   │ (2 bytes)│           │
└───┴───┴──────┴──────┴────────────────────┘

Details:
├─ Timestamp: Unix timestamp (seconds since 1970)
├─ Validity Window: 180 seconds (default)
├─ Receiver check: |now - timestamp| < validity_window
│
Format:
├─ Timestamp: uint64_t (8 bytes)
├─ Window: uint16_t (2 bytes) in seconds
├─ Example: validity_window = 180 (3 minutes)
│
Assumption:
└─ NTP synchronized all devices (±5 seconds tolerance)
```

#### TLV 5: Trust Score TLV (Type 127, Subtype 14) [OPTIONAL]
```
Byte Layout:
┌───┬───┬──────┬──────┬────────────┐
│127│Len│ OUI  │Sub│ Trust │ Factors │
│   │   │0x... │14 │ Score │ Bitmap  │
│   │   │      │   │ (1B)  │ (2 bytes)│
└───┴───┴──────┴──────┴────────────┘

Details:
├─ Trust Score: 0-100 percentage
├─ Factors (bitmap):
│  ├─ Bit 0: Frequency OK (rate normal)
│  ├─ Bit 1: TLV pattern consistent
│  ├─ Bit 2: TTL consistent
│  ├─ Bit 3: Port stability
│  ├─ Bit 4: No topology conflicts
│  └─ ...
│
Example:
├─ Score = 85 (8.5/10)
├─ Factors = 0b1111110 (bits 1-6 set)
└─ Missing: frequency anomaly detected
```

### 6.3 TLV Whitelist Policy

```
Default LLDP TLVs (Always Allowed):
├─ Chassis ID (Type 1)
├─ Port ID (Type 2)
├─ Time to Live (Type 3)
├─ Port Description (Type 4) [Limited length]
└─ System Name (Type 5) [Limited length]

OPTIONAL TLVs (by mode):

STRICT Mode - Minimal:
├─ Management Address (Type 8) [IPv4 only]
└─ LLDP-MED Capabilities (Type 126) [restricted]

COMPATIBLE Mode - Extended:
├─ System Description (Type 6) [vendor restricted]
├─ System Capabilities (Type 7)
├─ Port VLAN ID (Type 127, LLDP-MED)
├─ Link Aggregation (Type 127, LLDP-MED)
└─ Maximum Frame Size (Type 127, LLDP-MED)

Rejected TLVs (Always):
├─ Location Identification (Type 127, subtype 3) [privacy]
├─ Inventory (Type 127, subtype 6) [disclosure]
└─ Voice Signal QoS (Type 127, subtype 7) [not needed]

Policy File (YAML):
tlv_whitelist:
  strict:
    mandatory: [1, 2, 3]
    optional: [8]
  compatible:
    mandatory: [1, 2, 3]
    optional: [5, 6, 7, 8, 126]
  legacy:
    mandatory: [1, 2, 3]
    optional: []
  
  rules:
    port_description:
      max_length: 64
    system_name:
      max_length: 64
    system_description:
      max_length: 256
      allowed_vendors: ["Cisco", "Arista"]
```

---

## 7. SIGNATURE & VERIFICATION FLOW

### 7.1 Signing Flow (Sender Side)

```
Switch A wants to send LLDP:

Step 1: Prepare Core TLVs
├─ Chassis ID (MAC: 00:1A:2B:3C:4D:5E)
├─ Port ID (Interface: Gi0/1)
├─ TTL (120)
├─ Port Description (Core Link)
└─ System Name (switch-core-01)

Step 2: Prepare Security TLVs
├─ Sequence Number TLV: seq = 42
├─ Timestamp TLV: now = 1713607200
└─ (Cert TLV akan later if needed)

Step 3: Serialize Message
message = serialize(all_tlvs_except_signature)
hex_message = "011a2b3c4d5e02051...76a8b..."

Step 4: Create Signature
private_key = load("switch-core-01.key")
hash = SHA256(message)
r, s = ECDSA_Sign(hash, private_key)
signature = r || s  (64 bytes)

Step 5: Create Signature TLV
sig_tlv = create_tlv(
    type=127,
    subtype=10,
    value=signature
)

Step 6: Append Certificate (if cache miss)
cert_tlv = create_tlv(
    type=127,
    subtype=11,
    value=x509_certificate
)

Step 7: Construct Final LLDPDU
lldpdu = [
    core_tlvs,
    sig_tlv,
    cert_tlv,
    sequence_tlv,
    timestamp_tlv,
    end_of_lldpdu
]

Step 8: Send as Ethernet Frame
dst_mac = 01:80:C2:00:00:0E (LLDP multicast)
src_mac = 00:1A:2B:3C:4D:5E (Switch MAC)
ethertype = 0x88CC
payload = lldpdu
```

### 7.2 Verification Flow (Receiver Side)

```
Switch B receives LLDP:

Step 1: Parse Frame
frame = capture_ethernet_frame()
if ethertype != 0x88CC:
    drop()  # not LLDP

Step 2: Parse LLDPDU
lldpdu = parse_lldp_payload(frame)
tlvs = lldpdu.tlvs

Step 3: Locate Security TLVs
sig_tlv = find_tlv(type=127, subtype=10)
cert_tlv = find_tlv(type=127, subtype=11)
seq_tlv = find_tlv(type=127, subtype=12)
ts_tlv = find_tlv(type=127, subtype=13)

if not sig_tlv:
    if MODE == STRICT:
        drop()  # Signing mandatory
    elif MODE == COMPATIBLE:
        try_hmac_fallback()  # Try HMAC
    elif MODE == LEGACY:
        accept()  # Plain LLDP OK

Step 4: Verify Timestamp
timestamp = ts_tlv.value.timestamp
now = current_unix_time()
window = ts_tlv.value.window
if abs(now - timestamp) > window:
    drop()  # Too old

Step 5: Verify Sequence Number
seq = seq_tlv.value
src_addr = frame.source_mac
if not is_valid_sequence(src_addr, seq):
    drop()  # Replay attack
update_sequence_state(src_addr, seq)

Step 6: Extract or Fetch Certificate
if cert_tlv.size < 2048:
    cert = cert_tlv.value  # Inline
else:
    # Certificate reference → fetch from LDAP
    cert = fetch_certificate(cert_tlv.reference)

Step 7: Verify Certificate Chain
try:
    verify_chain(cert, root_ca)
except CertificateException:
    drop()  # Invalid cert

Step 8: Extract Public Key
pubkey = cert.public_key
if not has_extended_key_usage("LLDP-Signing"):
    drop()  # Not authorized for LLDP

Step 9: Reconstruct Message
message = serialize(core_tlvs_only)
# Exclude: sig_tlv, cert_tlv

Step 10: Verify Signature
hash = SHA256(message)
r, s = sig_tlv.value.split(32)
if not ECDSA_Verify(hash, r, s, pubkey):
    drop()  # Signature invalid

Step 11: ACCEPT + Process
accept()
send_to_anomaly_detection(tlv_data)
send_to_topology_validation(tlv_data)
update_behavioral_profile(src_mac, tlv_data)
```

### 7.3 HMAC Fallback (Mode 2: COMPATIBLE)

```
For devices that don't support ECDSA:

Signing (Sender):
├─ shared_key = pre-shared-key (MAC-based lookup)
├─ message = serialize(all_tlvs_except_hmac)
├─ hmac = HMAC_SHA256(message, shared_key)
└─ hmac_tlv = create_tlv(type=127, subtype=15, value=hmac)

Verification (Receiver):
├─ extract hmac_tlv
├─ lookup shared_key by (source_mac, vlan)
├─ message = serialize(core_tlvs_only)
├─ expected_hmac = HMAC_SHA256(message, shared_key)
├─ if computed != expected:
│   └─ drop()
└─ else: accept()

Caveats:
├─ HMAC alone = no non-repudiation
├─ Shared key distribution is challenge
├─ If key compromised, can't detect
└─ Use only for legacy, monitor carefully
```

---

## 8. ANOMALY DETECTION ENGINE

### 8.1 Behavioral Profile

Her cihaz için bir "normal davranış" profili tutulur:

```
Device Profile (switch-core-01):
{
    mac: "00:1A:2B:3C:4D:5E",
    mode: "strict",
    
    frequency: {
        baseline_interval: 30,  # seconds between LLDP
        acceptable_variance: ±10,  # -10 to +10 seconds
        alert_threshold: 5,  # 5 consecutive anomalies
    },
    
    tlv_pattern: {
        expected_tlvs: [1, 2, 3, 4, 5, 8, 127:10, 127:11, 127:12, 127:13],
        optional_tlvs: [7, 126],
        forbidden_tlvs: [127:3, 127:6],  # Location, Inventory
    },
    
    ttl_baseline: {
        expected: 120,
        acceptable_range: [100, 130],
    },
    
    port_distribution: {
        // Which ports does this device normally send from?
        port_gi0_0_to_gi0_10: {
            frequency: "expected",
            last_seen: 1713607200,
        },
        port_gi0_11: {
            frequency: "rare",  // Sometimes active
        },
    },
    
    system_name_history: [
        {version: "switch-core-01", first_seen: 1000000000, count: 9999},
        {version: "switch-core-01-new", first_seen: 1713600000, count: 5},
    ],
}
```

### 8.2 Anomaly Detection Rules

```
Rule 1: Frequency Anomaly
┌─ Trigger:
│  if (time_since_last_lldp > baseline * 3):
│     anomaly_score += 30
│  if (last_3_intervals are <1 second):
│     anomaly_score += 40  # Burst attack
│
└─ Action:
   if anomaly_score >= 70:
       log WARNING
   if anomaly_score >= 85:
       log ALERT

Rule 2: TLV Pattern Anomaly
┌─ Trigger:
│  if (unexpected_tlv_found):
│     anomaly_score += 25
│  if (forbidden_tlv found):
│     anomaly_score += 50
│
└─ Action:
   if forbidden_tlv:
       DROP packet immediately
   if unexpected_tlv:
       ACCEPT but mark for review

Rule 3: TTL Anomaly
┌─ Trigger:
│  if (ttl < 100 OR ttl > 130):
│     anomaly_score += 15
│
└─ Action:
   if score >= 70:
       log WARNING

Rule 4: Port Anomaly
┌─ Trigger:
│  if (lldp from normally-silent port):
│     anomaly_score += 20
│  if (first time seeing lldp from this port):
│     anomaly_score += 10
│
└─ Action:
   if new_port_never_seen:
       mark for topology review
   if normally_silent_port:
       log WARNING

Rule 5: Topology Sudden Change
┌─ Trigger:
│  topology_changed = (current_neighbors != last_neighbors)
│  if (topology_changed in < 1 minute):
│     anomaly_score += 50
│
└─ Action:
   if topology_changed:
       log CRITICAL: Topology change detected
       notify_operator()

Rule 6: New Device Arrival
┌─ Trigger:
│  if (never seen this MAC before):
│     anomaly_score = 100  (fully unknown)
│
└─ Action:
   if mode == STRICT:
       DROP
   if mode == COMPATIBLE:
       QUARANTINE to isolated VLAN
   if mode == LEGACY:
       ACCEPT but monitor

Rule 7: Certificate/Signature Anomaly
┌─ Trigger:
│  if (multiple signature failures in 10 sec):
│     anomaly_score += 60
│
└─ Action:
   log ALERT: Possible spoofing attempt
   block source MAC (temporary)

Rule 8: Replay Attack Pattern
┌─ Trigger:
│  if (same_sequence_seen_again):
│     anomaly_score = CRITICAL (>85)
│
└─ Action:
   DROP immediately
   log CRITICAL
   trigger incident response
```

### 8.3 Composite Anomaly Score

```
Calculation:
anomaly_score = Σ(individual_rule_scores) + cross_correlations

Example:
├─ Frequency anomaly: +30
├─ Unexpected TLV: +25
├─ New device: +100
├─ Port anomaly: +20
└─ Total: 175 → CRITICAL

Decision Logic:
if score < 30:
    NORMAL
elif score < 60:
    ATTENTION (log, continue monitoring)
elif score < 85:
    SUSPICIOUS (log warning, enhanced monitoring)
elif score >= 85:
    CRITICAL (log alert, possible remediation)

Remediation Options:
├─ Log alert
├─ Send SNMP trap
├─ Notify operator (email/SMS)
├─ Rate-limit source
├─ Temporary MAC block
├─ Quarantine to isolated VLAN
└─ Escalate to incident response
```

---

## 9. TOPOLOGY VALIDATION ENGINE

### 9.1 Topology Model

```
Graph Structure:
Nodes: Switches + Routers + APs
Edges: LLDP-reported links

Example:
switch-core-01 --[Gi0/0]--> switch-core-02 --[Gi0/0]
                                    │
                                    └──[Gi0/1]--> dist-switch-01
```

### 9.2 Validation Rules

```
Rule 1: Bidirectional Link Verification
┌─ Requirement:
│  if switch-A reports:
│     "I'm connected to switch-B on my port Gi0/1"
│  then switch-B must report:
│     "I'm connected to switch-A on some port"
│
├─ Failure Case:
│  A → "connected to B"
│  B → no mention of A
│  Result: SUSPICIOUS (one-way link = possible spoofing)
│
└─ Action:
   if unidirectional_link:
       anomaly_score += 40
       log WARNING: possible topology poisoning
```

```
Rule 2: No Multi-Homed Single Port
┌─ Requirement:
│  A port can't connect to 2 different neighbors simultaneously
│  (unless explicitly bonded/aggregated)
│
├─ Failure Case:
│  port Gi0/1 reports:
│     - neighbor: switch-B
│     - neighbor: switch-C
│
└─ Action:
   log CRITICAL: Topology poisoning detected
   block source MAC
   escalate to operator
```

```
Rule 3: Loop Detection
┌─ Requirement:
│  Topology must be loop-free (or if loops exist, spanning-tree must be aware)
│
├─ Detection:
│  DFS/BFS on topology graph
│  if (cycle found):
│      check if STP active
│      if (STP inactive):
│          anomaly = CRITICAL
│
└─ Action:
   if (unexpected loop):
       alert operator
       consider port disable
```

```
Rule 4: Distance Validation (TTL-based)
┌─ Logic:
│  LLDP TTL decreases by 1 for each hop
│  Expected max distance = baseline_ttl
│
├─ Check:
│  if (lldp from far device has TTL < baseline/2):
│      might be spoofed (TTL manipulation)
│
└─ Action:
   if (ttl anomaly):
       anomaly_score += 20
       flag for manual review
```

```
Rule 5: Layer-3 Consistency
┌─ Requirement:
│  If switch-A reports management IP 10.0.0.1/24
│  and connects to switch-B,
│  switch-B's reported IPs must be in compatible subnets
│
├─ Example:
│  switch-A: mgmt 10.0.0.1/24, connects to 192.168.1.1/24
│  switch-B (neighbor): mgmt 10.1.0.1/24
│  Result: potential routing anomaly (check BGP)
│
└─ Action:
   if (layer3 mismatch):
       cross-check with BGP/OSPF
       log for audit
```

```
Rule 6: Topology Baseline Comparison
┌─ Idea:
│  Compare current topology against:
│  ├─ last hour
│  ├─ last day
│  └─ baseline (expected topology)
│
├─ Metric:
│  if (topology_diff > threshold):
│      degree_of_change_score = calculate_diff()
│
└─ Action:
   if (unexpected change):
       log ALERT
       notify operator
       (might be legitimate: port failure, hotswap)
```

---

## 10. CONTROL PLANE PROTECTION (CoPP)

### 10.1 CoPP Policy Design

```
LLDP DoS Protection:

Rate Limiting:
├─ Per port: 100 pps (packets per second)
├─ Global LLDP: 1000 pps
├─ Burst allowance: 200 packets
└─ Window: 1 second

Queue Management:
├─ Priority: LOW (below routing protocols)
├─ FIFO order within LLDP queue
└─ Discard on overflow

Cisco IOS Config Example:
┌────────────────────────────────────────┐
│ class-map match-all LLDP               │
│  match access-group 101                │
│                                        │
│ policy-map CONTROL_PLANE_POLICY        │
│  class LLDP                            │
│   rate-limit 100 pps                   │
│   queue-limit 200 packets              │
│   priority-queue LOW                   │
│                                        │
│ control-plane                          │
│  service-policy input CONTROL_PLANE... │
└────────────────────────────────────────┘
```

### 10.2 CoPP Metrics

```
Monitoring:
├─ Packets dropped due to rate limit
├─ Queue depth over time
├─ CPU usage by LLDP processing
└─ Alert thresholds:
   ├─ Drops > 10/min → WARNING
   ├─ Drops > 100/min → CRITICAL
   └─ CPU > 30% for LLDP → ALERT
```

---

## 11. IMPLEMENTATION STRATEGY (ADIM-ADIM)

### Phase 1: Foundation (Weeks 1-4)

#### Task 1.1: PKI Setup
```
Steps:
1. Generate Root CA
   $ openssl genrsa -out root-ca.key 4096
   $ openssl req -new -x509 -days 3650 \
       -key root-ca.key -out root-ca.crt

2. Create Intermediate CA
   $ openssl genrsa -out intermediate-ca.key 2048
   $ openssl req -new \
       -key intermediate-ca.key -out intermediate-ca.csr
   $ openssl x509 -req -days 1825 \
       -in intermediate-ca.csr \
       -CA root-ca.crt -CAkey root-ca.key \
       -CAcreateserial -out intermediate-ca.crt

3. Setup CRL Distribution Point
   - LDAP server: cn=CRL,cn=config
   - HTTP endpoint: /crl.pem
   - Update script (daily cron)

4. Store Root CA offline (hardware security module)
```

#### Task 1.2: Device Certificate Generation
```
Steps:
1. Prepare CSR for each device
   $ openssl req -new -newkey ec:prime256v1 \
       -keyout switch-core-01.key \
       -out switch-core-01.csr \
       -subj "/CN=switch-core-01/O=YourOrg/C=TR"

2. Sign by Intermediate CA
   $ openssl x509 -req -days 365 \
       -in switch-core-01.csr \
       -CA intermediate-ca.crt \
       -CAkey intermediate-ca.key \
       -CAcreateserial -out switch-core-01.crt \
       -extfile <(echo "extendedKeyUsage = 1.3.6.1.4.1.9999.1.1")

3. Deploy to devices (SSH/SNMP)
   - Install certificate
   - Install private key
   - Verify chain
```

#### Task 1.3: Reference Implementation (Protocol Stack)
```
Deliverables:
├─ LLDP-Secure packet parser (Python)
├─ Signature generation module
├─ Verification module
├─ TLV builder/serializer
└─ Test vector suite

Pseudocode skeleton (Python):

class LLDPSecure:
    def __init__(self):
        self.cert = load_certificate()
        self.privkey = load_private_key()
    
    def create_signature_tlv(self, message):
        hash_obj = SHA256(message)
        r, s = ecdsa_sign(hash_obj, self.privkey)
        return TLV(type=127, subtype=10, value=r+s)
    
    def verify_signature(self, message, sig, pubkey):
        hash_obj = SHA256(message)
        r, s = sig[:32], sig[32:]
        return ecdsa_verify(hash_obj, r, s, pubkey)
    
    def build_lldp_frame(self, tlvs):
        core_tlvs = filter_tlvs(tlvs, whitelist)
        message = serialize(core_tlvs)
        sig_tlv = self.create_signature_tlv(message)
        seq_tlv = create_sequence_tlv()
        ts_tlv = create_timestamp_tlv()
        
        final_tlvs = core_tlvs + [sig_tlv, seq_tlv, ts_tlv]
        return serialize_lldp(final_tlvs)
```

### Phase 2: Core Engine Development (Weeks 5-8)

#### Task 2.1: Anomaly Detection Engine
```
Components:
├─ Device profile manager
├─ Real-time scoring engine
├─ Alert generation system
└─ Logging/persistence

Implementation:
├─ In-memory profile cache (Redis)
├─ Scoring logic (synchronous)
├─ Alert queue (async workers)
└─ Database (InfluxDB for time-series)
```

#### Task 2.2: Topology Validation Engine
```
Components:
├─ Graph builder
├─ Cycle detection (DFS)
├─ Bidirectional link verification
├─ Layer-3 consistency checker
└─ Baseline comparison

Implementation:
├─ NetworkX library (Python)
├─ Topology snapshot (daily)
├─ Diff algorithm (JSON-Patch)
└─ Change tracking (git-like)
```

#### Task 2.3: CoPP Integration
```
Components:
├─ Rate limit enforcer
├─ Queue management
├─ Metrics collection
└─ Alert system

Implementation:
├─ tc (traffic control) on Linux test bed
├─ iptables + netfilter hooks
├─ Prometheus metrics export
└─ Grafana dashboards
```

### Phase 3: Integration & Testing (Weeks 9-12)

#### Task 3.1: Cisco/Arista Integration
```
For Cisco (IOS-XE):
├─ NETCONF module (YANG data model)
├─ CLI commands for LLDP-Secure config
└─ Testing with virtual routers (Cisco IOL)

For Arista (EOS):
├─ eAPI integration
├─ Custom agent daemon
└─ Testing with vEOS
```

#### Task 3.2: Test Scenarios
```
Normal Operation:
├─ 100 switches in topology
├─ 10 minute capture
├─ Verify all signatures
└─ Check anomaly scores

Attack Scenarios:
├─ LLDP spoofing
├─ Topology poisoning
├─ Replay attacks
├─ DoS flooding
└─ Insider threats (malicious but signed)
```

#### Task 3.3: Penetration Testing
```
Tools:
├─ Scapy (packet crafting)
├─ GNS3 (network simulator)
├─ Wireshark (packet analysis)
└─ Custom attack scripts

Test Cases:
├─ Fake LLDP injection
├─ Signature tampering
├─ Certificate forgery attempts
└─ Sequence number manipulation
```

### Phase 4: Deployment & Operations (Weeks 13+)

#### Task 4.1: Rollout Strategy
```
Wave 1 (Pilot):
├─ 5 core switches → STRICT mode
├─ Enhanced monitoring
├─ 1 week observation

Wave 2 (Production):
├─ All core infrastructure → STRICT
├─ All distribution → COMPATIBLE
├─ 2 week stabilization

Wave 3 (Extended):
├─ Edge switches → COMPATIBLE
├─ Legacy devices → LEGACY + isolated

Rollback Plan:
├─ If anomalies > threshold:
│   disable LLDP-Secure (fallback to plain)
└─ Restore from previous config backup
```

#### Task 4.2: Operational Procedures
```
Daily:
├─ Monitor anomaly alerts
├─ Check CoPP stats
├─ Review topology changes

Weekly:
├─ CRL update verification
├─ Certificate expiry audit
├─ Behavioral baseline update

Monthly:
├─ Key rotation (if scheduled)
├─ Security event review
├─ Incident post-mortem (if any)

Quarterly:
├─ Penetration testing
├─ Configuration audit
├─ Performance benchmarking
```

---

## 12. ATTACK SENARYOLARI & NASIL YAKALANIR

### Scenario 1: Fake LLDP from Attacker PC

```
Setup:
├─ Attacker connects PC to port Gi0/10
├─ Crafts LLDP frame: "I'm switch-core-02"
├─ Sends raw Ethernet frame

Detection:

Step 1: Signature Verification ✓
┌─ Attacker doesn't have private key
│  └─ Signature verification fails
│
Step 2: ACTION
└─ DROP packet + log CRITICAL

Additional Detection:
├─ Anomaly: New device never seen before
├─ Trust Score: 0 (unknown)
├─ Topology: Port Gi0/10 can't be a core switch
│
Result: 🛑 BLOCKED
```

---

### Scenario 2: Topology Poisoning (Legitimate but Compromised Switch)

```
Setup:
├─ switch-dist-01 is compromised
├─ Valid certificate, private key intact
├─ Sends: "I'm connected to switch-core-01 on port Gi0/1"
├─ But: actually connected to distribution layer

Normal path: Core ↔ Distribution ↔ Access
Poisoned path: Core ↔ Attacker's host ↔ Distribution

Detection:

Step 1: Signature Verification ✓
┌─ Valid certificate
│ Valid signature
│  ✓ Passes all crypto checks
│
Step 2: Sequence/Timestamp ✓
├─ Normal sequence
├─ Recent timestamp
│  ✓ No replay detected
│
Step 3: Topology Validator ✓✗
┌─ switch-dist-01 says:
│   "I'm on port Gi0/1 of switch-core-01"
│
├─ But switch-core-01 says:
│   "Gi0/1 is connected to switch-dist-02"
│
└─ Bidirectional check fails!
   Topology inconsistency detected
   
Step 4: Anomaly Detection ✓✗
┌─ Unusual: topology changed suddenly
├─ switch-dist-01: behavior changed
│  (now reporting different neighbor)
└─ Behavior score drops
   anomaly = CRITICAL

Result: 🚨 ALERT
Action: 
├─ Log: "Topology poisoning suspected: switch-dist-01"
├─ Notify: Network operator
├─ Quarantine: Port (optional, operator decides)
└─ Root cause: Investigate if device compromised
```

---

### Scenario 3: Replay Attack

```
Setup:
├─ Attacker sniffs LLDP from switch-A
├─ Packet: seq=42, timestamp=1713607200, sig=valid
├─ Attacker saves and replays same packet later

Timeline:
├─ T=1713607200: Original packet sent (valid)
├─ T=1713607230: Attacker replays packet
│  (30 seconds later)

Detection:

Step 1: Timestamp Check ✓
┌─ Current time: 1713607230
│ Packet timestamp: 1713607200
│ Difference: 30 seconds > validity window (180s)
│ ✓ Actually within window, might pass depending on config
│
Step 2: Sequence Number Check ✓✓ (Primary Defense)
┌─ Last accepted from switch-A: seq=42
│ Incoming packet: seq=42
│ Window: [42+1 to 42+50] = [43 to 92]
│ 42 is NOT in window [43-92]
│
│ ✓ REPLAY DETECTED
│
Step 3: ACTION
└─ DROP packet + log CRITICAL
   "Replay attack detected from switch-A"

Result: 🛑 BLOCKED
```

---

### Scenario 4: DoS Attack (LLDP Flooding)

```
Setup:
├─ Attacker sends 10,000 LLDP pps to switch CPU
├─ Exhausts LLDP processing queue
├─ BGP, OSPF, SSH responses slow down

Detection:

Step 1: CoPP Rate Limit ✓
┌─ LLDP limit: 100 pps per port
│ Incoming: 10,000 pps
│ Action: Queue only first 100 pps
│ Remaining: DROPPED by kernel
│
Step 2: CPU Monitoring ✓
├─ LLDP process CPU: 5% (normal)
└─ If > 30%: alert operator

Step 3: Anomaly Detection ✓
┌─ Frequency anomaly: packets < 100ms apart
│ anomaly_score += 40
│ + other anomalies (random source MACs, etc.)
│ = CRITICAL
│
└─ Result: Source MAC blocked (temp)

Result: ✓ MITIGATED
Impact: BGP/OSPF/SSH unaffected (low priority)
```

---

### Scenario 5: Certificate Forgery Attempt

```
Setup:
├─ Attacker creates fake root CA
├─ Signs certificate with fake CA
├─ Sends LLDP with forged certificate

Detection:

Step 1: Certificate Chain Validation ✓
┌─ Receive cert: CN=fake-switch-01
│ Issuer: Fake Root CA
│ 
│ Receiver checks:
│ ├─ Is issuer in trust store?
│ │  └─ Only real Root CA in store
│ └─ Issuer not found!
│
Step 2: ACTION
└─ DROP certificate + sig + packet
   "Certificate chain validation failed"

Additional:
├─ CRL check (if cert exists elsewhere)
└─ Revocation status check

Result: 🛑 BLOCKED
```

---

### Scenario 6: Insider Threat (System Already Compromised)

```
Setup:
├─ Attacker has code execution on switch-A
├─ Has access to private key
├─ Valid certificate (theirs legitimately)
├─ Sends valid signed LLDP with malicious data:
│  "I'm now connected to switch-B on port Gi0/5"
│  (But actually connected to attacker's device)

Detection:

Step 1: Signature Verification ✓
├─ Valid certificate
├─ Valid signature
│ └─ ✓ Passes all crypto

Step 2: Replay Check ✓
├─ Sequence: incrementing normally
├─ Timestamp: current
│ └─ ✓ Not a replay

Step 3: TLV Whitelist ✓
├─ All TLVs allowed
│ └─ ✓ Passes

Step 4: Topology Validation ⚠️
┌─ switch-A says: "I'm on Gi0/5 of switch-B"
├─ But historical record: "I'm always on Gi0/1 of switch-B"
├─ Check switch-B:
│  └─ switch-B says: "Gi0/5 is not connected to anyone"
│
└─ Topology conflict!

Step 5: Behavioral Anomaly ⚠️
┌─ Port: normally Gi0/1 active, now Gi0/5
│ anomaly_score += 20
├─ Topology: sudden neighbor change
│ anomaly_score += 30
├─ All crypto OK: behavior is the issue
│ anomaly_score = 50 (suspicious)
│
└─ Trust Score drops from 95 → 40

Result: 🚨 SUSPICIOUS
Action:
├─ Log: "Possible insider threat or compromise"
├─ Cross-check: Physical port inspection
├─ Quarantine: (decide manually)
└─ Investigation: Review switch logs, access control
```

---

## 13. OPERASYONEL RUNBOOK

### 13.1 Normal Operations

#### Daily Check
```
Morning (9 AM):
$ lldp-secure status
Output:
├─ Devices in STRICT mode: 45 (all operational)
├─ Devices in COMPATIBLE mode: 120
├─ Anomalies (last 24h): 2 (benign)
├─ Topology changes: 0
├─ Certificate expiries (< 30 days): 0
└─ All green ✓

# Check alerts
$ lldp-secure alerts --severity CRITICAL
Output: "No critical alerts"

# Random spot check
$ lldp-secure verify-device switch-core-01
Output:
├─ Certificate: valid (expires 2027-04-19)
├─ Last LLDP: 5 seconds ago
├─ Signature: verified ✓
├─ Sequence: 1042 (healthy)
└─ Trust Score: 99/100 ✓
```

#### Weekly Audit
```
Monday 10 AM:
$ lldp-secure audit --mode weekly

Report:
├─ Devices checked: 165
├─ Certificates valid: 165/165
├─ Signatures verified: 98.5% (1642/1667)
├─ Anomalies: 5 (reviewed, all benign)
├─ Topology: consistent
├─ CRL current: yes (updated 2h ago)
└─ No action items
```

#### Monthly Review
```
First Monday of month:
$ lldp-secure audit --mode monthly

Certificate Expiry Report:
├─ Expiring in 30 days: 0 devices
├─ Expiring in 60 days: 3 devices (schedule renewal)
├─ Expired: 0
└─ Action: Renew 3 certs in next 2 weeks

Key Rotation Status:
├─ Last rotation: 3 months ago (on schedule)
├─ Next scheduled: 3 months from now
└─ All keys healthy

Incident Summary:
├─ Incidents: 0
├─ False positives: 2 (reviewed)
└─ True positives: 0 (good!)
```

### 13.2 Troubleshooting

#### Issue: Device Signature Verification Fails

```
Symptom:
$ lldp-secure verify-device switch-dist-05
Output:
├─ Certificate: valid
├─ Signature verification: FAILED
├─ Last working LLDP: 2 minutes ago
└─ Current status: dropped

Diagnosis Steps:

1. Check clock sync:
   $ ntpq -p switch-dist-05
   Output: should show time offset < 5ms
   
   If offset > 5s:
   └─ FIX: Restart NTP service

2. Check certificate:
   $ openssl x509 -in switch-dist-05.crt -text
   ├─ Valid dates OK?
   ├─ Has LLDP-Signing EKU?
   └─ Compare with on-device cert

3. Check private key:
   $ ssh switch-dist-05 "show crypto key"
   └─ matches certificate? (compare fingerprints)
   
   If mismatch:
   └─ FIX: Re-issue certificate, deploy

4. Check LLDP packet:
   $ tcpdump -i port -X -nn ether proto 0x88cc
   ├─ Packet has sig TLV?
   ├─ Signature length OK? (256 bytes)
   └─ Timestamp within window?

5. Verify algorithm:
   $ grep "algorithm" switch-dist-05.crt
   └─ Should be: id-ecPublicKey / prime256v1
   
   If RSA:
   └─ FIX: This device doesn't support ECDSA yet
      Fallback to HMAC or update firmware

Resolution:
└─ Most likely: clock skew or firmware version
```

#### Issue: Topology Poisoning Alert

```
Symptom:
Alert: "Topology inconsistency: switch-A claims to be on Gi0/1 of switch-B, but switch-B reports Gi0/1 connected to switch-C"

Steps:

1. Verify physical connectivity:
   $ # SSH to switch-B
   $ show interface Gi0/1 status
   Output: "switch-A connected" or "switch-C connected" ?
   
   If shows switch-C:
   └─ Someone physically changed the cable
      Check change log / ask network ops

2. Check LLDP on switch-B:
   $ show lldp neighbors interface Gi0/1
   Output: which neighbor does switch-B see?
   
   If different from switch-A's claim:
   └─ switch-A might be compromised
      Check for unexpected LLDP messages

3. Check switch-A configuration:
   $ show lldp neighbors
   └─ Does it match what we heard?
   
   If switch-A sends "Gi0/1 to B" but internally knows it's to C:
   └─ CRITICAL: Possible hack or misconfiguration

4. Cross-check BGP:
   $ show bgp neighbors | grep switch-A
   └─ Where does BGP think switch-A is?
   
   If BGP path differs from LLDP:
   └─ Routing likely unaffected, but investigate

5. Check device logs:
   $ ssh switch-A "show log | i LLDP"
   └─ Any errors, crashes, or reboots?
   
   If recently rebooted:
   └─ Might be flapping, give it 5 min to stabilize

6. Manual topology validation:
   $ lldp-secure topology --verify physical
   └─ Re-scan and regenerate baseline

Possible Root Causes:
├─ Physical cable change (legitimate)
├─ Device crash/reboot (needs monitoring)
├─ LLDP message ordering (transient)
├─ Device compromised (investigate immediately)
└─ Baseline out of sync (refresh)

Actions:
├─ If legitimate: update baseline
├─ If suspicious: isolate device + incident response
└─ If transient: wait 5 min, recheck
```

#### Issue: Certificate Expiry Approaching

```
Alert: "Certificate expires in 7 days: switch-core-02"

Steps:

1. Verify current cert:
   $ openssl x509 -in switch-core-02.crt -noout -dates
   Output: notAfter=2026-04-26
   
   Days remaining = (notAfter - today).days = 7

2. Generate new CSR:
   $ openssl req -new -newkey ec:prime256v1 \
       -keyout switch-core-02.key.new \
       -out switch-core-02.csr

3. Sign by Intermediate CA:
   $ openssl x509 -req -days 365 \
       -in switch-core-02.csr \
       -CA intermediate-ca.crt \
       -CAkey intermediate-ca.key \
       -out switch-core-02.crt.new \
       -extfile <(echo "extendedKeyUsage = 1.3.6.1.4.1.9999.1.1")

4. Deploy with overlap:
   Step 4a: Copy new cert to device (both on device)
   $ scp switch-core-02.crt.new switch-core-02:/certs/
   
   Step 4b: Configure device to use both:
   $ ssh switch-core-02 \
     "config t; \
      lldp-secure cert-chain primary /certs/switch-core-02.crt.new secondary /certs/switch-core-02.crt"
   
   Step 4c: Verify both work:
   $ lldp-secure verify-device switch-core-02
   Output: "Cert1 (new): valid, Cert2 (old): valid"
   
   Step 4d: Let both work for 5 days

5. After 5 days, switch primary:
   $ ssh switch-core-02 \
     "config t; \
      lldp-secure cert-chain primary /certs/switch-core-02.crt.new"

6. After old cert expires, revoke:
   $ lldp-secure revoke --serial 1234
   $ # Update CRL

Timeline:
├─ Day 1: Deploy new cert (both active)
├─ Day 5: Switch primary to new
├─ Day 8: Old expires (gracefully)
├─ Day 10: Revoke old cert
└─ Full transition done
```

### 13.3 Incident Response

#### Incident Type 1: Suspected Spoofing Attack

```
Alert Received: "Unknown device (MAC: AA:BB:CC:DD:EE:FF) sent LLDP"

Immediate Response (0-5 min):
├─ 1. Verify alert is accurate:
│  $ lldp-secure events --filter "source=AA:BB:CC:DD:EE:FF"
│  ├─ How many packets?
│  └─ From which interface?
│
├─ 2. Isolate interface (temporarily):
│  $ config t
│  $ interface GigabitEthernet 0/1
│  $ shutdown  # (or move to isolated VLAN)
│
├─ 3. Capture packet for analysis:
│  $ tcpdump -i port -w /tmp/lldp-attack.pcap
│  (let run for 30 seconds)
│
├─ 4. Notify supervisor
│  └─ "Potential LLDP spoofing on Gi0/1, interface isolated"

Short-term Response (5-30 min):
├─ 5. Analyze captured packets:
│  $ tshark -r /tmp/lldp-attack.pcap -O lldp
│  ├─ Check: Signature present?
│  ├─ Check: Certificate?
│  └─ Check: TLV contents (what's it claiming to be?)
│
├─ 6. Physical inspection:
│  $ # Check what's actually plugged into Gi0/1?
│  └─ Find unknown device, photograph, note MAC
│
├─ 7. Verify it's not a false positive:
│  $ lldp-secure inventory
│  └─ Is this a new legitimate device (deployment)?
│  (Check with ops: "Expecting new device on Gi0/1?")

Long-term Response (30 min - 24h):
├─ 8. If confirmed attack:
│  ├─ Document: MAC, timestamp, location
│  ├─ Block: Add MAC to deny-list
│  └─ Investigate: Where did attacker get access?
│     (Other ports? Wireless? Physical breach?)
│
├─ 9. If legitimate device:
│  ├─ Update device profile
│  ├─ Issue certificate (if STRICT mode)
│  └─ Bring interface back up

Post-Incident (24h+):
├─ 10. Review logs:
│  ├─ How long was it active undetected?
│  ├─ What did it try to do?
│  └─ Could it have caused damage?
│
└─ 11. Process improvement:
   ├─ Update anomaly thresholds?
   ├─ Reduce time to alert?
   ├─ Add additional port monitoring?
   └─ Review port security settings
```

#### Incident Type 2: Topology Poisoning Suspected

```
Alert: "Bidirectional link verification failed between switch-A and switch-B"

Immediate (0-10 min):
├─ 1. Confirm the conflict:
│  $ lldp-secure topology --verify
│  └─ Print detailed neighbor table
│
├─ 2. Check both devices:
│  $ ssh switch-A "show lldp neighbors"
│  Output: Reports neighbor switch-B on Gi0/1
│
│  $ ssh switch-B "show lldp neighbors | i switch-A"
│  Output: "No mention of switch-A"  ← CONFLICT
│
├─ 3. Check physical link:
│  $ # Physically test the cable
│  $ ping 10.0.0.1 (switch-A mgmt)
│  └─ Reachable? (L3 connectivity OK)
│
├─ 4. Check interface status:
│  $ ssh switch-A "show int Gi0/1"
│  └─ up/up? (L2 OK?)

Analysis (10-30 min):
├─ 5. Hypothesis: Is the link actually present?
│  Test 1: ARP resolution
│  $ arp -a | grep 10.0.0.2 (switch-B)
│  └─ MAC matches switch-B? (verify in inventory)
│
│  Test 2: MAC-based ping
│  $ arping 10.0.0.2
│  └─ Responds? (MAC layer OK)
│
├─ 6. Check STP:
│  $ show spanning-tree | i switch-B
│  └─ Is link blocked by STP? (would explain one-way)
│
├─ 7. Check LLDP on switch-B:
│  $ ssh switch-B
│  $ show lldp neighbors detail
│  └─ Is LLDP disabled on that port?
│
├─ 8. Check device state:
│  $ ssh switch-B "show version | i reboot"
│  └─ Recently rebooted? (learning LLDP neighbors)

Verdict:

If both devices claim the link:
└─ Okay, might be timing issue, not a poison attack

If switch-B denies the link (switch-A still claims):
├─ Case A: Port disabled on switch-B
│  └─ This is data link issue, not security
│
├─ Case B: LLDP off on switch-B
│  └─ Fix: Enable LLDP
│
├─ Case C: Link actually down (cable loose)
│  └─ Fix: Reseat cable, verify again
│
├─ Case D: switch-A sending fake LLDP
│  └─ SECURITY ISSUE:
│     ├─ Check if switch-A compromised
│     ├─ Review switch-A logs
│     ├─ Quarantine if needed
│     └─ Incident escalation

If switch-A has invalid certificate:
├─ Likely spoofing (not actually switch-A)
└─ See: Incident Type 1 (Spoofing)
```

---

## CONCLUSION

LLDP-Secure mimarisi, aşağıdaki katmanlar üzerine inşa edilir:

```
Layer 1 (Protocol):
  ├─ ECDSA-signed LLDP
  ├─ Sequence windowing
  └─ Timestamp validation

Layer 2 (Trust):
  ├─ PKI-based authentication
  ├─ Certificate chain validation
  └─ CRL checking

Layer 3 (Intelligence):
  ├─ Behavioral anomaly detection
  ├─ Topology validation
  └─ Trust scoring

Layer 4 (Resilience):
  ├─ Control plane protection (CoPP)
  ├─ Rate limiting
  └─ Graceful degradation (3-mode operation)

Result: Enterprise-grade network discovery security
```

---

## KAYNAKLAR & REFERANSLAR

- RFC 3954 (LLDP MIB)
- IEEE 802.1AB (LLDP Standard)
- NIST SP 800-56A (ECDSA guidance)
- OWASP Network Threats
- CIS Controls for network security

---

**Dokuman Sürümü**: 1.0  
**Son Güncelleme**: 2026-04-19  
**Statü**: Draft (Production Review Beklemede)
