from scapy.all import Ether, sendp, Raw, conf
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

privkey = read_file("pki/devices/switch-core-01.key")
pubkey = get_pubkey_from_cert("pki/devices/switch-core-01.crt") 

orch = LLDPSecureOrchestrator(mode="strict")
orch.set_keys(privkey, pubkey)

# LLDP Frame'ini oluştur ve imzala
frame = orch.create_lldp_frame(
    chassis_id=b'\x00\x1a\x2b\x3c\x4d\x5e',
    port_id=b'Gi0/1',
    ttl=120
)

raw_payload = frame.serialize()

# Scapy ile Ethernet Paketini Oluştur
src_mac = "00:1a:2b:3c:4d:5e"
lldp_mac = "01:80:c2:00:00:0e"
eth_frame = Ether(src=src_mac, dst=lldp_mac, type=0x88cc) / Raw(load=raw_payload)

print("[*] Scapy ile LLDP-Secure paketi Windows üzerinden gönderiliyor...")

# DİKKAT: iface kısmını kendi ağ kartınızın adıyla değiştirmeyi unutmayın!
# Göndericiyi de aynı Loopback arayüzüne yönlendiriyoruz
sendp(eth_frame, iface="Software Loopback Interface 1")
print("[+] Gönderim başarılı! (Kullanılan Arayüz: Software Loopback Interface 1)")