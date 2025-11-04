import struct
from scapy.all import Ether, IP, TCP, UDP, defragment
import ctypes
import time
import queue
#import feature_ext
import threading
#from model.store_to_pcap import Store_and_save
from feature_ext_2 import feature_extraction
from threading import Lock
from multiprocessing import Queue
from proto_service_map import ipv4_proto_map, ipv6_proto_map
data_lock = Lock()
packet_info= {}
id=0
hold_queue= Queue()
tuple_hold_queue= Queue()

def header_extract(packet_py):
    # Get the current time in hh:mm:ss format
    global id
    id=id+1
    global packet_info
    global hold_queue
    packet_info[id]= {}
    current_time = time.strftime("%H:%M:%S")
    packet_info[id]["No"]=id
    packet_info[id]["time"]= current_time
    # Convert ctypes pointer to raw bytes
    #packet_py = ctypes.string_at(packet_ptr, packet_len)
    # Use Scapy to parse the packet
    eth = Ether(packet_py)
    print(f"\nCaptured Packet:\n{eth.summary()}")
        # Pre-define with defaults
    total_length, flags, protocol_name, protocol_number, version, header_length = None, None, None, None, None, None
    identification, fragment_off, ttl, src_ip, dst_ip, dscp, ecn= (None,) * 7

    if IP in eth:
        ip = eth[IP]
        
        protocol_number = ip.proto
        protocol_name = ipv4_proto_map.get(protocol_number, "Unknown") # if protocol number is not in the dictionary, then it will return "Unknown"
        version= ip.version
        header_length= ip.ihl * 4
        dscp= ip.tos >> 2
        ecn= ip.tos & 0x03
        total_length= ip.len
        identification= ip.id
        flags= ip.flags
        fragment_off= ip.frag
        ttl= ip.ttl
        src_ip= ip.src
        dst_ip= ip.dst
        protocol= protocol_name
        #print(f"  Version: {ip.version}")
        #print(f"  Header Length: {ip.ihl * 4} bytes")
        #print(f"  DSCP: {ip.tos >> 2}")
        #print(f"  ECN: {ip.tos & 0x03}")
        #print(f"  Total Length: {ip.len}")
        #print(f"  Identification: {ip.id}")
        #print(f"  Flags: {ip.flags}")
        #print(f"  Fragment Offset: {ip.frag}")
        #print(f"  TTL: {ip.ttl}")
        print(f"  Protocol: {protocol}")
        packet_info[id]["ip_protocol"]= protocol
        #print(f"  Checksum: {ip.chksum}")
        print(f"  Source IP: {src_ip}")
        packet_info[id]["src_ip"]= src_ip
        print(f"  Destination IP: {dst_ip}")
        packet_info[id]["dst_ip"]= dst_ip
        # Process non-fragmented packets
        # Build the detail string:
    
    sequence_num, ack_num, data_offset, tcp_flag, window_size, checksum, urg_pointer, tcp_option= (None,) * 8
    src_port, dst_port, tcp_payload= None, None, None
    if TCP in ip:
        tcp = ip[TCP]
        src_port= tcp.sport
        dst_port= tcp.dport
        sequence_num= tcp.seq
        ack_num= tcp.ack
        data_offset= tcp.dataofs * 4
        tcp_flag= tcp.flags
        window_size= tcp.window
        checksum= tcp.chksum
        urg_pointer= tcp.urgptr
        tcp_option= tcp.options
        tcp_payload= tcp.payload
        print("\nTCP Header:")
        print(f"  Source Port: {src_port}")
        packet_info[id]["sport"]= src_port
        print(f"  Destination Port: {dst_port}")
        packet_info[id]["dport"]= dst_port
        #print(f"  Sequence Number: {tcp.seq}")
        #print(f"  Acknowledgment Number: {tcp.ack}")
        #print(f"  Data Offset: {tcp.dataofs * 4} bytes")
        #print(f"  Flags: {tcp.flags}")
        #print(f"  Window Size: {tcp.window}")
        #print(f"  Checksum: {tcp.chksum}")
        #print(f"  Urgent Pointer: {tcp.urgptr}")
        #print(f" Options: {tcp.options}")
    udp_checksum, udp_len, udp_payload= None, None, None
    if UDP in ip:
        udp = ip[UDP]
        src_port= udp.sport
        dst_port= udp.dport
        udp_checksum= udp.chksum
        udp_len= udp.len
        udp_payload= udp.payload
        print("\nUDP Header:")
        print(f"  Source Port: {src_port}")
        packet_info[id]["sport"]= src_port
        print(f"  Destination Port: {dst_port}")
        packet_info[id]["dport"]= dst_port
        #print(f"  Length: {udp.len}")
        #print(f"  Checksum: {udp.chksum}")
    detail_string = f"""
        type: {eth.type}
        Source MAC: {eth.src}
        Destination MAC: {eth.dst}

        Source IP: {src_ip}
        Destination IP: {dst_ip}

        Header: {protocol_name} 
        Source Port: {src_port}
        Destination Port: {dst_port}
        """

        # Optionally add other layers: TCP flags, checksums, etc.
    if TCP in ip:
        detail_string += f"""\
            TCP Flags: {tcp_flag}
            Sequence Number: {sequence_num}
            Acknowledgment: {ack_num}
            Window Size: {window_size}
            Checksum: {checksum}
            TCP payload size: {len(tcp_payload)}
            TCP payload: {tcp_payload}
            """
    elif UDP in ip:
        detail_string += f"""\
        UDP Length: {udp_len}
        Checksum: {udp_checksum}
        UDP payload size: {len(udp_payload)}
        UDP payload: {udp_payload}
        """

    # Store the detail string
    packet_info[id]['detail'] = detail_string
    #print(f'.........####$$$$%%%%%%%%detail_string: {detail_string}.................')
    hold_queue.put(packet_info[id])
    #process_packet(ip)
    #feature_ext.packet_handler(packet_ptr, packet_len)
    #Store_and_save(packet_ptr, packet_len)
    #flow_tuple, label=feature_extraction(packet_ptr, packet_len, id)
    flow_tuple, label=feature_extraction(packet_py, id)
    if not flow_tuple:
        return None
    prediction = "Normal" if label == 0 else "Anomaly"
    with data_lock:
        tuple_hold_queue.put({
                'src_ip': flow_tuple[0],
                'dst_ip': flow_tuple[1],
                'src_port': flow_tuple[2],
                'dst_port': flow_tuple[3],
                'protocol': flow_tuple[4],
                'status': prediction
        })

    return flow_tuple


def process_packet(ip):
    global packet_info
    global id
    global hold_queue
    """Process the fully reassembled or non-fragmented packet."""
    if TCP in ip:
        tcp = ip[TCP]
        print("\nTCP Header:")
        print(f"  Source Port: {tcp.sport}")
        packet_info[id]["sport"]= tcp.sport
        print(f"  Destination Port: {tcp.dport}")
        packet_info[id]["dport"]= tcp.dport
        #print(f"  Sequence Number: {tcp.seq}")
        #print(f"  Acknowledgment Number: {tcp.ack}")
        #print(f"  Data Offset: {tcp.dataofs * 4} bytes")
        #print(f"  Flags: {tcp.flags}")
        #print(f"  Window Size: {tcp.window}")
        #print(f"  Checksum: {tcp.chksum}")
        #print(f"  Urgent Pointer: {tcp.urgptr}")
        #print(f" Options: {tcp.options}")

    if UDP in ip:
        udp = ip[UDP]
        print("\nUDP Header:")
        print(f"  Source Port: {udp.sport}")
        packet_info[id]["sport"]= udp.sport
        print(f"  Destination Port: {udp.dport}")
        packet_info[id]["dport"]= udp.dport
        #print(f"  Length: {udp.len}")
        #print(f"  Checksum: {udp.chksum}")
    hold_queue.put(packet_info[id])
