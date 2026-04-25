"""
LLDP-Secure Protocol Implementation
Working PoC - 1 Week Sprint
"""

import struct
import hashlib
import time
import json
from typing import Dict, List, Tuple, Optional
from dataclasses import dataclass, asdict
from collections import defaultdict
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

# ============================================================================
# PART 1: TLV DEFINITIONS & PARSING
# ============================================================================
@dataclass
class ProfileObj:
    mode: str
    packet_count: int
    anomaly_score: int
    flags: list

@dataclass
class TLV:
    """Standard LLDP TLV structure"""
    tlv_type: int
    tlv_subtype: Optional[int] = None
    value: bytes = b''

    def serialize(self) -> bytes:
        """Serialize TLV to bytes"""
        if self.tlv_subtype is not None:
            value_with_subtype = bytes([self.tlv_subtype]) + self.value
        else:
            value_with_subtype = self.value
        
        length = len(value_with_subtype)
        
        # TLV Header: Type (7 bits) + Length (9 bits)
        if self.tlv_type == 127:  # Organizationally Specific
            header = struct.pack('!H', (self.tlv_type << 9) | length)
            return header + value_with_subtype
        else:
            header = struct.pack('!H', (self.tlv_type << 9) | length)
            return header + value_with_subtype
    
    @staticmethod
    def deserialize(data: bytes, offset: int = 0) -> Tuple['TLV', int]:
        """Parse TLV from bytes, return (TLV, next_offset)"""
        if len(data) < offset + 2:
            return None, offset
        
        header = struct.unpack('!H', data[offset:offset+2])[0]
        tlv_type = (header >> 9) & 0x7F
        length = header & 0x1FF
        
        if length == 0:
            return TLV(tlv_type, value=b''), offset + 2
        
        value_start = offset + 2
        value_end = value_start + length
        value = data[value_start:value_end]
        
        tlv_subtype = None
        if tlv_type == 127 and len(value) > 0:
            tlv_subtype = value[0]
            value = value[1:]
        
        return TLV(tlv_type, tlv_subtype, value), value_end


class LLDPFrame:
    """LLDP Data Unit container"""
    
    def __init__(self):
        self.tlvs: List[TLV] = []
    
    def add_tlv(self, tlv: TLV):
        self.tlvs.append(tlv)
    
    def add_core_tlv(self, tlv_type: int, value: bytes):
        """Add standard (non-org-specific) TLV"""
        self.tlvs.append(TLV(tlv_type, value=value))
    
    def add_org_tlv(self, subtype: int, value: bytes):
        """Add organizationally specific TLV (type 127)"""
        value_with_subtype = bytes([subtype]) + value
        self.tlvs.append(TLV(127, tlv_subtype=subtype, value=value))
    
    def get_message_bytes_for_signature(self) -> bytes:
        """Get serialized TLVs excluding signature TLVs"""
        message = b''
        for tlv in self.tlvs:
            # Skip signature-related TLVs
            if tlv.tlv_type == 127 and tlv.tlv_subtype in [10, 11]:  # Sig, Cert
                continue
            message += tlv.serialize()
        return message
    
    def serialize(self) -> bytes:
        """Serialize all TLVs + End TLV"""
        data = b''
        for tlv in self.tlvs:
            data += tlv.serialize()
        # End of LLDPDU
        data += struct.pack('!H', 0)  # Type 0, Length 0
        return data
    
    def parse(self, data: bytes) -> bool:
        """Parse from bytes"""
        offset = 0
        while offset < len(data):
            tlv, offset = TLV.deserialize(data, offset)
            if tlv is None:
                break
            if tlv.tlv_type == 0:  # End TLV
                break
            self.tlvs.append(tlv)
        return True
    
    def get_tlv(self, tlv_type: int, subtype: Optional[int] = None) -> Optional[TLV]:
        """Find first TLV of type"""
        for tlv in self.tlvs:
            if tlv.tlv_type == tlv_type:
                if subtype is None or tlv.tlv_subtype == subtype:
                    return tlv
        return None
    
    def get_all_tlvs(self, tlv_type: int, subtype: Optional[int] = None) -> List[TLV]:
        """Find all TLVs of type"""
        result = []
        for tlv in self.tlvs:
            if tlv.tlv_type == tlv_type:
                if subtype is None or tlv.tlv_subtype == subtype:
                    result.append(tlv)
        return result


# ============================================================================
# PART 2: LLDP-SECURE SIGNING & VERIFICATION
# ============================================================================

class LLDPSecureSigner:
    """Sign LLDP frames with ECDSA"""
    
    def __init__(self, private_key_pem: bytes):
        """Load private key from PEM"""
        self.private_key = serialization.load_pem_private_key(
            private_key_pem,
            password=None,
            backend=default_backend()
        )
        self.public_key = self.private_key.public_key()
    
    def sign_frame(self, frame: LLDPFrame, add_timestamp: bool = True) -> TLV:
        """
        Sign LLDP frame
        Returns: Signature TLV (type 127, subtype 10)
        """
        message = frame.get_message_bytes_for_signature()
        
        # Create hash
        digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
        digest.update(message)
        hash_value = digest.finalize()
        
        # Sign with ECDSA
        signature_der = self.private_key.sign(hash_value, ec.ECDSA(hashes.SHA256()))
        
        # Convert DER to r||s format (256 bytes total for P-256)
        r, s = decode_dss_signature(signature_der)
        sig_bytes = r.to_bytes(32, byteorder='big') + s.to_bytes(32, byteorder='big')
        
        return TLV(127, tlv_subtype=10, value=sig_bytes)
    
    def get_public_key_pem(self) -> bytes:
        """Export public key for sharing"""
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )


class LLDPSecureVerifier:
    """Verify LLDP frame signatures"""
    
    def __init__(self, public_key_pem: bytes):
        """Load public key from PEM"""
        self.public_key = serialization.load_pem_public_key(
            public_key_pem,
            backend=default_backend()
        )
    
    def verify_frame(self, frame: LLDPFrame) -> Tuple[bool, str]:
        """
        Verify LLDP frame signature
        Returns: (is_valid, reason_if_failed)
        """
        # Get signature TLV
        sig_tlv = frame.get_tlv(127, 10)
        if sig_tlv is None:
            return False, "No signature TLV found"
        
        if len(sig_tlv.value) != 64:
            return False, f"Invalid signature length: {len(sig_tlv.value)}"
        
        # Get message (exclude signature)
        message = frame.get_message_bytes_for_signature()
        
        # Create hash
        digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
        digest.update(message)
        hash_value = digest.finalize()
        
        # Parse signature (r||s format)
        r = int.from_bytes(sig_tlv.value[:32], byteorder='big')
        s = int.from_bytes(sig_tlv.value[32:], byteorder='big')
        signature_der = encode_dss_signature(r, s)
        
        # Verify
        try:
            self.public_key.verify(signature_der, hash_value, ec.ECDSA(hashes.SHA256()))
            return True, "Signature valid"
        except Exception as e:
            return False, f"Signature verification failed: {str(e)}"


# ============================================================================
# PART 3: SEQUENCE & TIMESTAMP MANAGEMENT
# ============================================================================

class SequenceManager:
    """Manage sequence numbers for replay detection"""
    
    def __init__(self, window_size: int = 50):
        self.window_size = window_size
        self.device_state: Dict[str, int] = {}  # MAC -> last_sequence
    
    def get_next_sequence(self) -> int:
        """Get next sequence number"""
        return int(time.time() * 1000) & 0xFFFFFFFF
    
    def create_sequence_tlv(self, seq_num: int) -> TLV:
        """Create sequence number TLV (type 127, subtype 12)"""
        seq_bytes = struct.pack('!I', seq_num)
        return TLV(127, tlv_subtype=12, value=seq_bytes)
    
    def create_timestamp_tlv(self, validity_window_seconds: int = 180) -> TLV:
        """Create timestamp TLV (type 127, subtype 13)"""
        timestamp = int(time.time())
        window = validity_window_seconds
        ts_bytes = struct.pack('!Q', timestamp) + struct.pack('!H', window)
        return TLV(127, tlv_subtype=13, value=ts_bytes)
    
    def verify_sequence(self, source_mac: str, seq_num: int) -> Tuple[bool, str]:
        """Verify sequence number (replay detection)"""
        if source_mac not in self.device_state:
            self.device_state[source_mac] = seq_num
            return True, "First packet from this source"
        
        last_seq = self.device_state[source_mac]
        
        # Check if in valid window
        if seq_num <= last_seq or seq_num > (last_seq + self.window_size):
            return False, f"Sequence out of window: {seq_num} not in ({last_seq}, {last_seq + self.window_size}]"
        
        self.device_state[source_mac] = seq_num
        return True, "Sequence valid"
    
    def verify_timestamp(self, frame: LLDPFrame) -> Tuple[bool, str]:
        """Verify timestamp is recent"""
        ts_tlv = frame.get_tlv(127, 13)
        if ts_tlv is None:
            return False, "No timestamp TLV"
        
        if len(ts_tlv.value) < 10:
            return False, "Invalid timestamp TLV format"
        
        timestamp = struct.unpack('!Q', ts_tlv.value[:8])[0]
        window = struct.unpack('!H', ts_tlv.value[8:10])[0]
        
        now = int(time.time())
        if abs(now - timestamp) > window:
            return False, f"Timestamp too old: {now - timestamp}s > {window}s window"
        
        return True, "Timestamp valid"


# ============================================================================
# PART 4: ANOMALY DETECTION
# ============================================================================

class AnomalyDetector:
    """Real-time anomaly scoring"""
    
    def __init__(self):
        self.device_profiles: Dict[str, Dict] = {}
        self.packet_history: Dict[str, List] = defaultdict(list)
        self.HISTORY_WINDOW = 300  # 5 minutes
    
    def register_device(self, mac: str, mode: str = "strict"):
        """Register new device profile"""
        if mac not in self.device_profiles:
            self.device_profiles[mac] = {
                "mode": mode,
                "last_packet_time": time.time(),
                "packet_count": 0,
                "tlv_baseline": None,
                "anomaly_score": 0,
                "flags": []
            }
    
    def analyze_packet(self, source_mac: str, frame: LLDPFrame) -> Dict:
        """
        Analyze LLDP packet for anomalies
        Returns: anomaly report
        """
        self.register_device(source_mac)
        profile = self.device_profiles[source_mac]
        
        now = time.time()
        anomaly_score = 0
        findings = []
        
        # Rule 1: Frequency Anomaly
        if profile["last_packet_time"]:
            time_delta = now - profile["last_packet_time"]
            # Expected: ~30 seconds, baseline variance ±10
            if time_delta < 5:  # Too fast = possible burst attack
                anomaly_score += 40
                findings.append("FREQUENCY: Burst detected (< 5s)")
            elif time_delta > 120:  # Too slow = might be offline
                anomaly_score += 20
                findings.append("FREQUENCY: Unusual interval (> 120s)")
        
        # Rule 2: TLV Pattern Anomaly
        current_tlv_types = set([tlv.tlv_type for tlv in frame.tlvs])
        if profile["tlv_baseline"] is None:
            profile["tlv_baseline"] = current_tlv_types
        else:
            if current_tlv_types != profile["tlv_baseline"]:
                new_tlvs = current_tlv_types - profile["tlv_baseline"]
                if new_tlvs:
                    anomaly_score += 25
                    findings.append(f"TLV: Unexpected TLVs {new_tlvs}")
        
        # Rule 3: Signature presence
        sig_tlv = frame.get_tlv(127, 10)
        if profile["mode"] == "strict" and sig_tlv is None:
            anomaly_score += 50
            findings.append("SIGNATURE: Missing (strict mode)")
        
        # Rule 4: TTL check
        ttl_tlv = frame.get_tlv(3)
        if ttl_tlv and len(ttl_tlv.value) >= 2:
            ttl = struct.unpack('!H', ttl_tlv.value)[0]
            if ttl < 100 or ttl > 130:
                anomaly_score += 15
                findings.append(f"TTL: Anomalous value {ttl}")
        
        # Update profile
        profile["last_packet_time"] = now
        profile["packet_count"] += 1
        profile["anomaly_score"] = anomaly_score
        profile["flags"] = findings
        
        # Add to history
        self.packet_history[source_mac].append({
            "time": now,
            "anomaly_score": anomaly_score
        })
        
        # Cleanup old history
        cutoff = now - self.HISTORY_WINDOW
        self.packet_history[source_mac] = [
            p for p in self.packet_history[source_mac] if p["time"] > cutoff
        ]
        
        return {
            "source_mac": source_mac,
            "anomaly_score": anomaly_score,
            "severity": self._score_to_severity(anomaly_score),
            "findings": findings,
            "profile": asdict(self._profile_to_obj(profile)) if profile else None
        }
    
    def _score_to_severity(self, score: int) -> str:
        if score < 30:
            return "NORMAL"
        elif score < 60:
            return "ATTENTION"
        elif score < 85:
            return "SUSPICIOUS"
        else:
            return "CRITICAL"
    
    def _profile_to_obj(self, profile):
        return ProfileObj(
            mode=profile["mode"],
            packet_count=profile["packet_count"],
            anomaly_score=profile["anomaly_score"],
            flags=profile["flags"]
        )


# ============================================================================
# PART 5: TOPOLOGY MANAGEMENT
# ============================================================================

class TopologyValidator:
    """Validate LLDP topology"""
    
    def __init__(self):
        self.topology: Dict[str, Dict] = {}  # device -> {neighbors: []}
        self.baseline = None
    
    def extract_neighbor_info(self, frame: LLDPFrame) -> Optional[Dict]:
        """Extract neighbor info from LLDP frame"""
        chassis_id_tlv = frame.get_tlv(1)
        port_id_tlv = frame.get_tlv(2)
        
        if not chassis_id_tlv or not port_id_tlv:
            return None
        
        return {
            "chassis_id": chassis_id_tlv.value.hex(),
            "port_id": port_id_tlv.value.hex(),
            "timestamp": time.time()
        }
    
    def update_topology(self, source_mac: str, neighbor_info: Dict):
        """Update topology graph"""
        if source_mac not in self.topology:
            self.topology[source_mac] = {"neighbors": []}
        
        # Check for unidirectional links
        self.topology[source_mac]["neighbors"] = [neighbor_info]
    
    def validate_bidirectional(self, device_a: str, device_b: str) -> Tuple[bool, str]:
        """Check if link is bidirectional"""
        if device_a not in self.topology or device_b not in self.topology:
            return False, "One device not in topology"
        
        a_sees_b = any(n["chassis_id"] == device_b for n in self.topology[device_a]["neighbors"])
        b_sees_a = any(n["chassis_id"] == device_a for n in self.topology[device_b]["neighbors"])
        
        if a_sees_b and b_sees_a:
            return True, "Bidirectional link verified"
        elif a_sees_b or b_sees_a:
            return False, "Unidirectional link (possible poisoning)"
        else:
            return False, "No link found"
    
    def get_topology_report(self) -> Dict:
        """Generate topology report"""
        return {
            "devices": len(self.topology),
            "topology": self.topology,
            "timestamp": time.time()
        }


# ============================================================================
# PART 6: MAIN ORCHESTRATOR
# ============================================================================

class LLDPSecureOrchestrator:
    """Main controller"""
    
    def __init__(self, mode: str = "compatible"):
        self.mode = mode
        self.signer: Optional[LLDPSecureSigner] = None
        self.verifier: Optional[LLDPSecureVerifier] = None
        self.sequence_manager = SequenceManager()
        self.anomaly_detector = AnomalyDetector()
        self.topology_validator = TopologyValidator()
        self.events_log = []
    
    def set_keys(self, private_key_pem: bytes, public_key_pem: bytes):
        """Set signing/verification keys"""

        # Sender tarafı (signing)
        if private_key_pem is not None:
            self.signer = LLDPSecureSigner(private_key_pem)
        else:
            self.signer = None

        # Receiver tarafı (verification)
        if public_key_pem is not None:
            self.verifier = LLDPSecureVerifier(public_key_pem)
        else:
            self.verifier = None
    def create_lldp_frame(self, chassis_id: bytes, port_id: bytes,
                          ttl: int = 120, add_signature: bool = True) -> LLDPFrame:
        """Create signed LLDP frame"""
        frame = LLDPFrame()
        
        # Core TLVs
        frame.add_core_tlv(1, chassis_id)  # Chassis ID
        frame.add_core_tlv(2, port_id)     # Port ID
        frame.add_core_tlv(3, struct.pack('!H', ttl))  # TTL
        
        # Sequence + Timestamp
        seq_num = self.sequence_manager.get_next_sequence()
        frame.add_tlv(self.sequence_manager.create_sequence_tlv(seq_num))
        frame.add_tlv(self.sequence_manager.create_timestamp_tlv())
        
        # Sign
        if add_signature and self.signer:
            sig_tlv = self.signer.sign_frame(frame)
            frame.add_tlv(sig_tlv)
        
        return frame
    
    def process_lldp_frame(self, raw_frame: bytes, source_mac: str) -> Dict:
        """
        Process received LLDP frame
        Returns: verdict + anomaly report
        """
        report = {
            "source_mac": source_mac,
            "timestamp": time.time(),
            "steps": [],
            "verdict": "ACCEPT",
            "anomaly_report": None,
            "topology_report": None
        }
        
        # Step 1: Parse
        frame = LLDPFrame()
        if not frame.parse(raw_frame):
            report["verdict"] = "DROP"
            report["steps"].append(("PARSE", "Failed"))
            return report
        report["steps"].append(("PARSE", "OK"))
        
        # Step 2: Signature verification
        if self.mode in ["strict", "compatible"]:
            if self.verifier:
                is_valid, reason = self.verifier.verify_frame(frame)
                if not is_valid:
                    if self.mode == "strict":
                        report["verdict"] = "DROP"
                        report["steps"].append(("SIGNATURE", f"FAILED: {reason}"))
                        return report
                    else:
                        report["steps"].append(("SIGNATURE", f"WARNING: {reason}"))
                else:
                    report["steps"].append(("SIGNATURE", "OK"))
        
        # Step 3: Sequence/Replay check
        seq_tlv = frame.get_tlv(127, 12)
        if seq_tlv:
            seq_num = struct.unpack('!I', seq_tlv.value)[0]
            is_valid, reason = self.sequence_manager.verify_sequence(source_mac, seq_num)
            if not is_valid:
                report["verdict"] = "DROP"
                report["steps"].append(("SEQUENCE", f"FAILED: {reason}"))
                return report
            report["steps"].append(("SEQUENCE", "OK"))
        
        # Step 4: Timestamp check
        is_valid, reason = self.sequence_manager.verify_timestamp(frame)
        if not is_valid:
            report["verdict"] = "DROP"
            report["steps"].append(("TIMESTAMP", f"FAILED: {reason}"))
            return report
        report["steps"].append(("TIMESTAMP", "OK"))
        
        # Step 5: Anomaly detection
        anomaly_report = self.anomaly_detector.analyze_packet(source_mac, frame)
        report["anomaly_report"] = anomaly_report
        report["steps"].append(("ANOMALY", f"Score: {anomaly_report['anomaly_score']} ({anomaly_report['severity']})"))
        
        if anomaly_report["severity"] == "CRITICAL" and self.mode == "strict":
            report["verdict"] = "QUARANTINE"
            report["steps"].append(("ACTION", "Quarantine (critical anomaly)"))
        
        # Step 6: Topology update
        neighbor_info = self.topology_validator.extract_neighbor_info(frame)
        if neighbor_info:
            self.topology_validator.update_topology(source_mac, neighbor_info)
            report["topology_report"] = self.topology_validator.get_topology_report()
        
        report["steps"].append(("TOPOLOGY", "Updated"))
        
        self.events_log.append(report)
        
        return report
    
    def get_status_report(self) -> Dict:
        """Get overall system status"""
        return {
            "mode": self.mode,
            "devices_tracked": len(self.anomaly_detector.device_profiles),
            "events_processed": len(self.events_log),
            "topology_nodes": len(self.topology_validator.topology),
            "last_event": self.events_log[-1] if self.events_log else None
        }


if __name__ == "__main__":
    print("LLDP-Secure Library loaded successfully")
