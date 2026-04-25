import time

class Link:
    def __init__(self, node1, node2):
        self.node1 = node1
        self.node2 = node2

    def transmit(self, sender, data):
        receiver = self.node2 if sender == self.node1 else self.node1
        receiver.receive(data, sender.name)


class Node:
    def __init__(self, name, orchestrator=None):
        self.name = name
        self.links = []
        self.orchestrator = orchestrator

    def connect(self, other):
        link = Link(self, other)
        self.links.append(link)
        other.links.append(link)

    def send(self, data):
        for link in self.links:
            link.transmit(self, data)

    def receive(self, data, source):
        print(f"\n[{self.name}] Packet received from {source}")

        if self.orchestrator:
            report = self.orchestrator.process_lldp_frame(
                data,
                source_mac=source
            )

            print(f"[{self.name}] Verdict: {report['verdict']}")

            if report.get("steps"):
                for step in report["steps"]:
                    print(f"  - {step}")

            if report.get("anomaly_report"):
                print(f"  Anomaly: {report['anomaly_report']}")

        else:
            print(f"[{self.name}] No processing logic")


class NetworkSimulator:
    def __init__(self):
        self.nodes = {}

    def add_node(self, name, orchestrator=None):
        node = Node(name, orchestrator)
        self.nodes[name] = node
        return node

    def connect(self, n1, n2):
        self.nodes[n1].connect(self.nodes[n2])

    def show_topology(self):
        print("\n--- NETWORK TOPOLOGY ---")
        for name, node in self.nodes.items():
            neighbors = [
                l.node2.name if l.node1 == node else l.node1.name
                for l in node.links
            ]
            print(f"{name} -> {neighbors}")
        print("------------------------")


# ---------------------------
# ATTACK FUNCTIONS
# ---------------------------

def tamper_header(raw):
    raw = bytearray(raw)
    raw[0] ^= 0xFF
    return bytes(raw)


def tamper_signature(raw):
    raw = bytearray(raw)
    raw[-1] ^= 0xAA
    return bytes(raw)


def replay_attack(node, raw):
    print("\n[ATTACK] Replay attack")
    node.send(raw)
    node.send(raw)


# ---------------------------
# MAIN SIMULATION
# ---------------------------

def run_simulation(sender_node, orchestrator_sender):
    print("\n=== NORMAL FLOW ===")

    frame = orchestrator_sender.create_lldp_frame(
        chassis_id=b'\x00\x1a\x2b\x3c\x4d\x5e',
        port_id=b'Gi0/1',
        ttl=120
    )

    raw = frame.serialize()
    sender_node.send(raw)

    time.sleep(1)

    print("\n=== HEADER TAMPER ===")
    sender_node.send(tamper_header(raw))

    time.sleep(1)

    print("\n=== SIGNATURE TAMPER ===")
    sender_node.send(tamper_signature(raw))

    time.sleep(1)

    print("\n=== REPLAY ATTACK ===")
    replay_attack(sender_node, raw)