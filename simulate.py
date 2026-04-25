import threading
import time

from advanced_network_gui import AdvancedNetworkGUI
from lldp_secure import LLDPSecureOrchestrator

# orchestrator setup
sender = LLDPSecureOrchestrator()
receiver = LLDPSecureOrchestrator()

# key setup (gerekirse değiştir)
try:
    receiver.set_keys(None, sender.public_key_pem)
except:
    print("Key setup kontrol et")

# GUI oluştur
gui = AdvancedNetworkGUI()

# topoloji
gui.add_node("Switch-1", 200, 200)
gui.add_node("Switch-2", 600, 200)
gui.connect("Switch-1", "Switch-2")


def simulation():
    time.sleep(1)

    frame = sender.create_lldp_frame(
        chassis_id=b'\x00\x1a\x2b\x3c\x4d\x5e',
        port_id=b'Gi0/1',
        ttl=120
    )

    raw = frame.serialize()

    # ---------------- NORMAL ----------------
    report = receiver.process_lldp_frame(raw, "Switch-1")
    gui.animate_packet("Switch-1", "Switch-2", report["verdict"])
    gui.log_security(report)

    time.sleep(1)

    # ---------------- HEADER ATTACK ----------------
    tampered = bytearray(raw)
    tampered[0] ^= 0xFF

    report = receiver.process_lldp_frame(bytes(tampered), "Switch-1")
    gui.animate_packet("Switch-1", "Switch-2", report["verdict"])
    gui.log_security(report)

    time.sleep(1)

    # ---------------- SIGNATURE ATTACK ----------------
    tampered = bytearray(raw)
    tampered[-1] ^= 0xAA

    report = receiver.process_lldp_frame(bytes(tampered), "Switch-1")
    gui.animate_packet("Switch-1", "Switch-2", report["verdict"])
    gui.log_security(report)

    time.sleep(1)

    # ---------------- REPLAY ATTACK ----------------
    report1 = receiver.process_lldp_frame(raw, "Switch-1")
    gui.animate_packet("Switch-1", "Switch-2", report1["verdict"])
    gui.log_security(report1)

    report2 = receiver.process_lldp_frame(raw, "Switch-1")
    gui.animate_packet("Switch-1", "Switch-2", report2["verdict"])
    gui.log_security(report2)


# thread (GUI donmaması için)
threading.Thread(target=simulation, daemon=True).start()

gui.run()