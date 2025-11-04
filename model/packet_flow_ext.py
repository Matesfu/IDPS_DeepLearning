import time
from scapy.all import *
from scapy.all import Ether
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP
import proto_service_map
import numpy as np
from collections import defaultdict, deque
from scapy.layers.http import HTTPRequest

class FlowAnalyzer:
    FLOW_TIMEOUT=60
    def __init__(self, time_out= 60):
        self.flows= {}
        self.previous_timestamps= {}
        self.time_out= time_out
    def process_packet(self, packet):
        flow_key= proto_service_map.proto_identify(packet)
        length= len(packet)
        # Remove expired flows before processing new packet
        self._remove_expired_flows()

        if flow_key not in self.flows:
            swapped_flow_key = (flow_key[1], flow_key[0],
                      flow_key[3], flow_key[2],flow_key[4])
            if swapped_flow_key in self.flows:
                #extract feature in the backward direction
                flow= self.flows[swapped_flow_key]
                flow["flow_packet"].append(packet)
                flow['dpkts']+=1
                flow['dbytes']+= length
                flow['total_len'].append(length)
                if flow['dttl']==0: 
                    flow['dttl'] = self.ttl_extract(packet)
                if swapped_flow_key in self.previous_timestamps:
                    flow["dinpkt"]= packet.time- self.previous_timestamps[swapped_flow_key]
                self.previous_timestamps[swapped_flow_key]= packet.time
                if flow_key[4]=='tcp':
                    tcp= packet[TCP]
                    flow["ack_flag_cnt"] += tcp.flags.A
                    flow["syn_flag_cnt"] += tcp.flags.S
                    flow["fin_flag_cnt"] += tcp.flags.F
                    flow["rst_flag_cnt"] += tcp.flags.R
                    flow["psh_flag_cnt"] += tcp.flags.P
                    flow["urg_flag_cnt"] += tcp.flags.U
                    if flow["init_win_bytes_bwd"] ==0:
                        flow["init_win_bytes_bwd"] = tcp.window #initial TCP window size of the first packet in the backward direction
                flow["total_bwd_packets"] += 1
                flow["total_length_bwd_packets"] += length
                flow["bwd_packet_length_max"] = max(flow["bwd_packet_length_max"], length)
                flow["bwd_packet_length_min"] = min(flow["bwd_packet_length_min"], length)
                flow['bwd_times'].append(packet.time)
                delta = packet.time - flow['last_seen']
                flow["flow_iat_max"] = max(flow["flow_iat_max"], delta)
                flow["flow_iat_min"] = min(flow["flow_iat_min"], delta)
                flow['last_seen']= packet.time
                return
            self.flows[flow_key]= {"flow_packet":[],
                "total_len": [], "spkts": 0, "dpkts": 0, "sbytes": 0, "dbytes": 0, "sttl": 0, "dttl": 0, "sinpkt": 0, "dinpkt": 0,
                "ct_state_ttl": 0, "start_time": packet.time, "last_seen": packet.time, "state":[], "ack_flag_cnt":0, "syn_flag_cnt": 0, "fin_flag_cnt": 0, 
                "rst_flag_cnt": 0, "psh_flag_cnt": 0, "urg_flag_cnt": 0, "init_win_bytes_fwd": 0, "init_win_bytes_bwd": 0, "flow_duration": 0,
        "total_fwd_packets": 0, "total_bwd_packets": 0, "total_length_fwd_packets": 0, "total_length_bwd_packets": 0, "fwd_packet_length_max": 0, "fwd_packet_length_min": float('inf'), "bwd_packet_length_max": 0, "bwd_packet_length_min": float('inf'),
        "fwd_times": [], "bwd_times": [], "flow_bytes_s": 0, "flow_packets_s": 0, "packet_length_mean": 0, "packet_length_std": 0, "packet_length_variance": 0, "flow_iat_mean": 0, "flow_iat_std": 0, "flow_iat_max": 0, "flow_iat_min": float('inf'), "fwd_iat_total": 0, "bwd_iat_total": 0,
        "fwd_iat_mean": 0, "bwd_iat_mean": 0, "fwd_iat_std": 0, "bwd_iat_std": 0, "flag_psh": 0, "flag_urg": 0, "fin_flag_cnt": 0, "syn_flag_cnt": 0, "rst_flag_cnt": 0, "ack_flag_cnt": 0, "ece_flag_cnt": 0, "down_up_ratio": 0, "avg_packet_size": 0, "init_win_bytes_fwd": 0,
        "init_win_bytes_bwd": 0, "active_mean": 0, "active_std": 0, "active_max": 0, "active_min": float('inf'), "idle_mean": 0, "idle_std": 0, "idle_max": 0, "idle_min": float('inf'), "ct_state_ttl": 0
            }
            #extract feature in the forward direction
        flow= self.flows[flow_key]
        flow["flow_packet"].append(packet)
        flow["spkts"]+=1
        flow["sbytes"]+= length
        flow['total_len'].append(length)
        if flow['dttl']==0:
            flow["sttl"]= self.ttl_extract(packet)
        
        # Calculate sinpkt (inter-arrival time for source packets)
        if flow_key in self.previous_timestamps:
            flow["sinpkt"] = packet.time - self.previous_timestamps[flow_key]
        self.previous_timestamps[flow_key] = packet.time
        if flow_key[4]=='tcp':
                    tcp= packet[TCP]
                    flow["ack_flag_cnt"] += tcp.flags.A
                    flow["syn_flag_cnt"] += tcp.flags.S
                    flow["fin_flag_cnt"] += tcp.flags.F
                    flow["rst_flag_cnt"] += tcp.flags.R
                    flow["psh_flag_cnt"] += tcp.flags.P
                    flow["urg_flag_cnt"] += tcp.flags.U
                    #initial TCP window size of the first packet in the forward direction
                    if(flow["init_win_bytes_fwd"]==0):
                        flow["init_win_bytes_fwd"] = tcp.window #TCP window size, which indicates how much data the sender is willing to receive before requiring an acknowledgment.
        flow["total_fwd_packets"] += 1
        flow["total_length_fwd_packets"] += length
        flow["fwd_packet_length_max"] = max(flow["fwd_packet_length_max"], length)
        flow["fwd_packet_length_min"] = min(flow["fwd_packet_length_min"], length)
        flow['fwd_times'].append(packet.time)
        delta = packet.time - flow['last_seen']
        flow["flow_iat_max"] = max(flow["flow_iat_max"], delta)
        flow["flow_iat_min"] = min(flow["flow_iat_min"], delta)
        flow['last_seen']= packet.time
        return
    def feature_extract(self, completed_flow, key):
        new_feature= proto_service_map.feature
        flow= completed_flow[key]
        # Compute derived features
        total_len= flow["total_len"]
        duration = flow['Start_time'] - flow['last_seen']
        new_feature["flow_duration"] = duration
        new_feature["flow_bytes_s"] = sum(total_len) / duration if duration > 0 else 0
        new_feature["flow_packets_s"] = len(flow["flow_packet"]) / duration if duration > 0 else 0
        new_feature["packet_length_mean"] = np.mean(total_len)
        new_feature["packet_length_std"] = np.std(total_len)
        new_feature["packet_length_variance"] = np.var(total_len)
        new_feature["avg_packet_size"] = np.mean(total_len)

        if len(flow["fwd_times"]) > 1:
            iats = np.diff(flow["fwd_times"])
            new_feature["fwd_iat_mean"] = np.mean(iats)
            new_feature["fwd_iat_std"] = np.std(iats)
            new_feature["fwd_iat_total"] = np.sum(iats)

        new_feature["down_up_ratio"] = (
        flow["total_length_bwd_packets"] / flow["total_length_fwd_packets"]
        if flow["total_length_fwd_packets"] > 0 else 0
        )  
        if len(flow["bwd_times"]) > 1:
                    iats = np.diff(flow["bwd_times"])
                    new_feature["bwd_iat_mean"] = np.mean(iats)
                    new_feature["bwd_iat_std"] = np.std(iats)
                    new_feature["bwd_iat_total"] = np.sum(iats)
        
        # Calculate features
        flow_duration = flow["last_seen"] - flow["start_time"]
        flow["flow_duration"] = flow_duration

        # Calculate rate
        flow["rate"] = flow["sbytes"] / flow_duration if flow_duration > 0 else 0
        
        # Calculate sload, dload
        flow["sload"] = flow["sbytes"] / flow_duration if flow_duration > 0 else 0
        flow["dload"] = flow["dbytes"] / flow_duration if flow_duration > 0 else 0

        # Calculate sloss, dloss (losses for source and destination)
        flow["sloss"] = flow["spkts"] - flow["total_fwd_packets"]
        flow["dloss"] = flow["dpkts"] - flow["total_bwd_packets"]

        # Calculate sjit, djit (jitter)
        flow["sjit"] = np.std(flow['fwd_times']) if len(flow['fwd_times']) > 1 else 0
        flow["djit"] = np.std(flow['bwd_times']) if len(flow['bwd_times']) > 1 else 0

        # Calculate swin, stcpb, dtcpb
        flow["swin"] = flow["init_win_bytes_fwd"]
        flow["stcpb"] = flow["syn_flag_cnt"]  # Example, can be refined
        flow["dtcpb"] = flow["syn_flag_cnt"]  # Example, can be refined

        # Further features like trans_depth, response_body_len, ct_state_ttl, etc., can be computed based on flow data
        flow["trans_depth"] = len(flow["state"])  # Example, based on flow states
        flow["response_body_len"] = flow["sbytes"]  # Example, based on source bytes
        flow["ct_state_ttl"] = flow["sttl"] - flow["dttl"]  # Difference between TTL

    def check_completed_flows(self):
        current_time= time.time()
        completed_flows= {}
        key=()
        for flow_key, flow in list(self.flows.items()):
            if current_time - flow["last_seen"]>self.time_out:
                completed_flows[flow_key]= flow
                key= flow_key
                del self.flows[flow_key]
        if completed_flows:        
            self.feature_extract(completed_flows, key)
        return completed_flows   
    
    def _remove_expired_flows(self):
        """Removes flows that have been inactive for longer than FLOW_TIMEOUT."""
        current_time = time.time()
        expired_flows = [
            key for key, flow in self.flows.items() 
            if (current_time - flow["last_seen"]) > self.FLOW_TIMEOUT
        ]
        
        # Remove expired flows
        for key in expired_flows:
            del self.flows[key]
        
        if expired_flows:
            print(f"Removed {len(expired_flows)} expired flows.")
    def ttl_extract(self, packet):
        if IP in packet:
            return packet[IP].ttl
        elif IPv6 in packet:
            return packet[IPv6].hlim
        else:
            return 0

analyzer = FlowAnalyzer(timeout=60)

# Simulate packet capture
packets = rdpcap("network_traffic.pcap")
analyzer.process_packet(packets)

# Get flows that have timed out
completed_flows = analyzer.check_completed_flows()
print(completed_flows)
 