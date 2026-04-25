#!/usr/bin/env python3
"""
Quick PKI Setup for LLDP-Secure
Generates CA + Device certificates in 2 minutes
"""

import os
import subprocess
from pathlib import Path
from datetime import datetime

class PKISetup:
    def __init__(self, base_dir: str = "./pki"):
        self.base_dir = Path(base_dir)
        self.base_dir.mkdir(exist_ok=True)
        self.ca_dir = self.base_dir / "ca"
        self.devices_dir = self.base_dir / "devices"
        self.ca_dir.mkdir(exist_ok=True)
        self.devices_dir.mkdir(exist_ok=True)
    
    def run_cmd(self, cmd: str, description: str = "") -> bool:
        """Run shell command"""
        try:
            print(f"  → {description}...", end=" ")
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            if result.returncode == 0:
                print("✓")
                return True
            else:
                print(f"✗ ({result.stderr})")
                return False
        except Exception as e:
            print(f"✗ ({e})")
            return False
    
    def setup_root_ca(self):
        """Create Root CA (self-signed)"""
        print("\n[1/4] Creating Root CA...")
        
        key_file = self.ca_dir / "root-ca.key"
        cert_file = self.ca_dir / "root-ca.crt"
        
        if cert_file.exists():
            print("  → Root CA already exists")
            return
        
        # Generate key
        self.run_cmd(
            f"openssl genrsa -out {key_file} 4096",
            "Generate RSA-4096 key"
        )
        
        # Create cert
        self.run_cmd(
            f"""openssl req -new -x509 -days 3650 \
                -key {key_file} \
                -out {cert_file} \
                -subj "/CN=NetworkRootCA/O=LLDP-Secure/C=TR" """,
            "Create Root CA certificate (10 years)"
        )
        
        print(f"  Root CA created: {cert_file}")
    
    def setup_intermediate_ca(self):
        """Create Intermediate CA"""
        print("\n[2/4] Creating Intermediate CA...")
        
        root_key = self.ca_dir / "root-ca.key"
        root_cert = self.ca_dir / "root-ca.crt"
        int_key = self.ca_dir / "intermediate-ca.key"
        int_csr = self.ca_dir / "intermediate-ca.csr"
        int_cert = self.ca_dir / "intermediate-ca.crt"
        
        if int_cert.exists():
            print("  → Intermediate CA already exists")
            return
        
        # Generate key
        self.run_cmd(
            f"openssl genrsa -out {int_key} 2048",
            "Generate Intermediate CA key"
        )
        
        # Create CSR
        self.run_cmd(
            f"""openssl req -new \
                -key {int_key} \
                -out {int_csr} \
                -subj "/CN=Infrastructure-CA/O=LLDP-Secure/C=TR" """,
            "Create CSR"
        )
        
        # Create extfile for CA constraints
        extfile = self.ca_dir / "ca.ext"
        with open(extfile, 'w') as f:
            f.write("""basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
""")
        
        # Sign with Root CA
        self.run_cmd(
            f"""openssl x509 -req -days 1825 \
                -in {int_csr} \
                -CA {root_cert} -CAkey {root_key} \
                -CAcreateserial \
                -out {int_cert} \
                -extfile {extfile} """,
            "Sign by Root CA (5 years)"
        )
        
        print(f"  Intermediate CA created: {int_cert}")
    
    def create_device_cert(self, device_name: str = "switch-core-01"):
        """Create device certificate"""
        print(f"\n[3/4] Creating device certificate: {device_name}...")
        
        int_cert = self.ca_dir / "intermediate-ca.crt"
        int_key = self.ca_dir / "intermediate-ca.key"
        
        device_key = self.devices_dir / f"{device_name}.key"
        device_csr = self.devices_dir / f"{device_name}.csr"
        device_cert = self.devices_dir / f"{device_name}.crt"
        
        if device_cert.exists():
            print(f"  → Certificate already exists: {device_cert}")
            return device_key, device_cert
        
        # Generate EC key (P-256)
        self.run_cmd(
            f"openssl ecparam -name prime256v1 -genkey -noout -out {device_key}",
            f"Generate ECDSA P-256 key for {device_name}"
        )
        
        # Create CSR
        self.run_cmd(
            f"""openssl req -new \
                -key {device_key} \
                -out {device_csr} \
                -subj "/CN={device_name}/O=LLDP-Secure/C=TR" """,
            "Create CSR"
        )
        
        # Create extfile for device EKU
        extfile = self.devices_dir / f"{device_name}.ext"
        with open(extfile, 'w') as f:
            f.write(f"""keyUsage = digitalSignature
extendedKeyUsage = 1.3.6.1.4.1.9999.1.1
subjectAltName = DNS:{device_name}.local, IP:10.0.0.1
""")
        
        # Sign by Intermediate CA
        self.run_cmd(
            f"""openssl x509 -req -days 365 \
                -in {device_csr} \
                -CA {int_cert} -CAkey {int_key} \
                -CAcreateserial \
                -out {device_cert} \
                -extfile {extfile} """,
            f"Sign device certificate (1 year)"
        )
        
        print(f"  Device certificate created: {device_cert}")
        return device_key, device_cert
    
    def create_chain_file(self):
        """Create certificate chain (for distribution)"""
        print("\n[4/4] Creating certificate chain file...")
        
        int_cert = self.ca_dir / "intermediate-ca.crt"
        root_cert = self.ca_dir / "root-ca.crt"
        chain_file = self.ca_dir / "ca-chain.crt"
        
        chain_content = ""
        
        with open(int_cert, 'r') as f:
            chain_content += f.read()
        
        with open(root_cert, 'r') as f:
            chain_content += f.read()
        
        with open(chain_file, 'w') as f:
            f.write(chain_content)
        
        print(f"  Chain file created: {chain_file}")
    
    def verify_setup(self):
        """Verify PKI setup"""
        print("\n[VERIFY] Checking PKI setup...")
        
        root_cert = self.ca_dir / "root-ca.crt"
        int_cert = self.ca_dir / "intermediate-ca.crt"
        
        # Verify intermediate cert
        result = subprocess.run(
            f"openssl verify -CAfile {root_cert} {int_cert}",
            shell=True, capture_output=True, text=True
        )
        
        if "OK" in result.stdout:
            print("  ✓ Certificate chain valid")
        else:
            print(f"  ✗ Chain verification failed: {result.stderr}")
    
    def print_summary(self):
        """Print setup summary"""
        print("\n" + "="*60)
        print("PKI Setup Complete!")
        print("="*60)
        print(f"\nCA Files:")
        print(f"  Root CA:         {self.ca_dir / 'root-ca.crt'}")
        print(f"  Intermediate CA: {self.ca_dir / 'intermediate-ca.crt'}")
        print(f"  Chain file:      {self.ca_dir / 'ca-chain.crt'}")
        print(f"\nDevice Files:")
        print(f"  Location: {self.devices_dir}")
        print(f"\nQuick test:")
        print(f"  python3 test_lldp_secure.py")
        print("="*60 + "\n")


if __name__ == "__main__":
    import sys
    
    setup = PKISetup()
    
    try:
        setup.setup_root_ca()
        setup.setup_intermediate_ca()
        
        # Create multiple device certs for testing
        devices = ["switch-core-01", "switch-core-02", "switch-dist-01"]
        for device in devices:
            setup.create_device_cert(device)
        
        setup.create_chain_file()
        setup.verify_setup()
        setup.print_summary()
        
    except Exception as e:
        print(f"\n✗ Setup failed: {e}")
        sys.exit(1)
