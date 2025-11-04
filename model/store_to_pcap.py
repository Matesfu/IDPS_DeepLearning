import time
from scapy.all import *
from scapy.all import Ether, wrpcap
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP
import proto_service_map
import ctypes
class StorePcap:
    def __init__(self, timeout):
        self.timeout= timeout
        self.packet_store={}
    def _store_to_pcap(self, packet):
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst

            packet_key= (src_ip, dst_ip,)

        elif ARP in packet:
            # Extract ARP-specific fields
            src_ip = packet[ARP].psrc
            dst_ip = packet[ARP].pdst

            packet_key=(src_ip, dst_ip)

        elif IPv6 in packet:
            # Extract IPv6-specific fields
            src_ip = packet[IPv6].src
            dst_ip = packet[IPv6].dst


            packet_key=(src_ip, dst_ip)

        elif Ether in packet:
            # Handle other Ethernet types
            eth_type = packet[Ether].type

            packet_key= ("-", "-")  # No IP information available

        if packet_key not in self.packet_store:
            swapped_packet_key= (packet_key[1], packet_key[0])
            if swapped_packet_key in self.packet_store:
                self.packet_store[swapped_packet_key]["pkt"].append(packet)
            else:
                self.packet_store[packet_key]={"time": time.time(), "pkt": []}
                self.packet_store[packet_key]["pkt"].append(packet)
        else:
            self.packet_store[packet_key]["pkt"].append(packet)        
    
    def check_completed_packet(self):
        """Retrieves completed packet flows after the timeout period."""
        current_time = time.time()
        completed_packets = []

        # Iterate over stored packets and check timeout condition
        for flow_key in list(self.packet_store.keys()):
            if current_time - self.packet_store[flow_key]["time"] > self.timeout:
                completed_packets.extend(self.packet_store[flow_key]["pkt"])  # Collect timed-out packets
                del self.packet_store[flow_key]  # Remove from storage

        return completed_packets  
    
packet_collector = StorePcap(timeout=60)

def Store_and_save(packet_ptr, packet_len):
    # Simulate packet capture
    packet_data = bytes(ctypes.string_at(packet_ptr, packet_len))
    packet_data_scapy= packet = Ether(packet_data)
    packet_collector._store_to_pcap(packet_data_scapy)

    # Get flows that have timed out
    completed_packet = packet_collector.check_completed_packet()
    if(completed_packet):
        wrpcap("captured_packets.pcap", completed_packet)
        print(f"the captured stored in: captured_packets.pcap ")
    else:
        print("No packets collected within the time window.")