from scapy.all import sniff, Ether, Raw
from lldp_secure import LLDPSecureOrchestrator
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization

def read_file(path):
    with open(path, 'rb') as f:
        return f.read()

# Sertifikadan public key'i çıkaran yeni fonksiyon
def get_pubkey_from_cert(cert_path):
    cert_data = read_file(cert_path)
    cert = x509.load_pem_x509_certificate(cert_data, default_backend())
    return cert.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

# Artık doğrudan .crt okumak yerine içindeki public key'i alıyoruz
pubkey = get_pubkey_from_cert("pki/devices/switch-core-01.crt") 

orch = LLDPSecureOrchestrator(mode="compatible")
orch.set_keys(None, pubkey)

def process_scapy_packet(pkt):
    if pkt.haslayer(Ether) and pkt[Ether].type == 0x88cc:
        if pkt.haslayer(Raw):
            raw_bytes = bytes(pkt[Raw].load)
            src_mac = pkt[Ether].src
            
            print(f"\n[+] {src_mac} adresinden LLDP paketi yakalandı. Doğrulanıyor...")
            report = orch.process_lldp_frame(raw_bytes, source_mac=src_mac)
            
            print(f"Karar: {report['verdict']}")
            if report['anomaly_report']:
                print(f"Anomali Skoru: {report['anomaly_report']['anomaly_score']}")
            print("-" * 40)

print("[*] Ağ dinleniyor (Sniffing)... Paketi bekliyoruz.")

# DİKKAT: iface kısmını kendi ağ kartınızın adıyla değiştirmeyi unutmayın!


# filter="ether proto 0x88cc" kısmını tamamen kaldırdık
sniff(iface="Software Loopback Interface 1", prn=process_scapy_packet, store=0)