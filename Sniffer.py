from scapy.all import *

def packet_callback(packet):
    print("\n========== Packet Captured ==========")

    # IP Layer
    if packet.haslayer(IP):
        ip_layer = packet[IP]
        print(f"[+] Source IP      : {ip_layer.src}")
        print(f"[+] Destination IP : {ip_layer.dst}")

    # Protocol Detection
    if packet.haslayer(TCP):
        print("[+] Protocol       : TCP")
        print(f"[+] Source Port    : {packet[TCP].sport}")
        print(f"[+] Destination Port: {packet[TCP].dport}")

    elif packet.haslayer(UDP):
        print("[+] Protocol       : UDP")
        print(f"[+] Source Port    : {packet[UDP].sport}")
        print(f"[+] Destination Port: {packet[UDP].dport}")

    elif packet.haslayer(ICMP):
        print("[+] Protocol       : ICMP")

    # Payload
    if packet.haslayer(Raw):
        print(f"[+] Payload        : {packet[Raw].load}")

# Start sniffing
print("Starting Network Sniffer...")
sniff(prn=packet_callback, count=20)