from scapy.utils import PcapReader
from scapy.layers.dot11 import Dot11

FILE_NAME = "short.pcap"

def process_pcap():
    print("Lecture du fichier :", FILE_NAME)
    for dot11_packet in PcapReader(FILE_NAME):
        if dot11_packet.haslayer(Dot11):
            print(dot11_packet.summary())

process_pcap()
