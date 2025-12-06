from scapy.all import *
from scapy.layers.dot11 import Dot11, Dot11AssoReq

PCAP_FILE = "short.pcap"

def count_association_requests(pcap_file):
    count = 0
    for pkt in PcapReader(pcap_file):
        if pkt.haslayer(Dot11):
            dot11 = pkt.getlayer(Dot11)
            if dot11.type == 0 and dot11.subtype == 0:
                count += 1
                print(f"Association Request: src={dot11.addr2}, dest AP={dot11.addr1}")
    print(f"\nNombre total de tentatives d'association: {count}")

count_association_requests(PCAP_FILE)
