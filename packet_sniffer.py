from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw

def process_packet(packet):
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = "Other"

        if packet.haslayer(TCP):
            protocol = "TCP"
        elif packet.haslayer(UDP):
            protocol = "UDP"
        elif packet.haslayer(ICMP):
            protocol = "ICMP"

        print(f"[{protocol}] {src_ip} -> {dst_ip}")

        if packet.haslayer(Raw):
            payload = packet[Raw].load
            print(f"Payload: {payload[:100]}")

print("Starting packet sniffer... Press Ctrl+C to stop")
sniff(prn=process_packet, store=False)
