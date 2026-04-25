import tkinter as tk
import time

class AdvancedNetworkGUI:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("LLDP Secure Network Simulator")

        self.canvas = tk.Canvas(self.root, width=800, height=400, bg="white")
        self.canvas.pack()

        self.nodes = {}

        # LOG PANEL
        self.log = tk.Text(self.root, height=6)
        self.log.pack(fill="x")

        # SECURITY PANEL
        self.security_panel = tk.Text(self.root, height=10, bg="black", fg="lime")
        self.security_panel.pack(fill="x")

    def add_node(self, name, x, y):
        node = self.canvas.create_oval(x-30, y-30, x+30, y+30, fill="lightblue")
        self.canvas.create_text(x, y, text=name)

        self.nodes[name] = {
            "pos": (x, y),
            "shape": node
        }

    def connect(self, n1, n2):
        x1, y1 = self.nodes[n1]["pos"]
        x2, y2 = self.nodes[n2]["pos"]

        self.canvas.create_line(x1, y1, x2, y2, width=2)

    def log_message(self, msg):
        self.log.insert(tk.END, msg + "\n")
        self.log.see(tk.END)

    def log_security(self, report):
        self.security_panel.insert(tk.END, "\n--- SECURITY REPORT ---\n")

        for step in report.get("steps", []):
            self.security_panel.insert(tk.END, f"{step}\n")

        if report.get("anomaly_report"):
            score = report["anomaly_report"].get("anomaly_score", "N/A")
            self.security_panel.insert(tk.END, f"Anomaly Score: {score}\n")

        self.security_panel.insert(
            tk.END,
            f"FINAL VERDICT: {report['verdict']}\n"
        )

        self.security_panel.see(tk.END)

    def animate_packet(self, sender, receiver, verdict):
        x1, y1 = self.nodes[sender]["pos"]
        x2, y2 = self.nodes[receiver]["pos"]

        packet = self.canvas.create_oval(x1-5, y1-5, x1+5, y1+5, fill="black")

        steps = 25
        for _ in range(steps):
            dx = (x2 - x1) / steps
            dy = (y2 - y1) / steps
            self.canvas.move(packet, dx, dy)
            self.root.update()
            time.sleep(0.02)

        # renk belirleme
        color = "green" if verdict == "ACCEPT" else "red"
        self.canvas.itemconfig(self.nodes[receiver]["shape"], fill=color)

        self.log_message(f"{sender} → {receiver} : {verdict}")

        self.canvas.delete(packet)

    def run(self):
        self.root.mainloop()