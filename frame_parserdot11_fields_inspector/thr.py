from scapy.all import *
from scapy.layers.dot11 import Dot11

def feature(frame):
    return frame.sprintf("%Dot11.type% %Dot11.subtype%")

def parse(frame):
    if frame.haslayer(Dot11):
        print("ToDS:", frame.FCfield & 0b00000001 != 0)
        print("MF:", frame.FCfield & 0b00000010 != 0)
        print("WEP:", frame.FCfield & 0b01000000 != 0)

        print("src MAC:", frame.addr2)
        print("dest MAC:", frame.addr1)
        print("BSSID:", frame.addr3)

        print("Duration ID:", frame.ID)
        print("Sequence Control:", frame.SC)

        print("Type/Subtype:", feature(frame))
        print("\n")

sniff(offline="short.pcap", prn=parse)
