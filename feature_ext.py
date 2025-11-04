import struct
from scapy.all import *
import ctypes
import time
from collections import deque
import numpy as np
from scapy.layers.http import HTTPRequest
from collections import defaultdict
import math
import pandas as pd
from scapy.all import Ether, IP, TCP, UDP, defragment


from scapy.all import Ether, IP, TCP, Raw
from collections import defaultdict
import time
import math
import os
import model_test
import proto_service_map
feature_ID=0

class UNSWFeatureExtractor:
    def __init__(self):
        # Initialize all feature trackers
        self.reset_session_trackers()
        self.connection_stats = defaultdict(lambda: defaultdict(int))
        self.flow_timestamps = defaultdict(list)
        self.ftp_commands = defaultdict(list)
        self.http_methods = defaultdict(list)
        self.last_timestamp = time.time()
        self.current_flow_key = None
        self.packet_counter=0
        
    def reset_session_trackers(self):
        """Reset per-session tracking variables"""
        self.src_pkts = 0
        self.dst_pkts = 0
        self.src_bytes = 0
        self.dst_bytes = 0
        self.src_loss = 0
        self.dst_loss = 0
        self.src_interarrival = []
        self.dst_interarrival = []
        self.src_jitter = []
        self.dst_jitter = []
        self.src_window = []
        self.dst_window = []
        self.tcp_rtt = []
        self.synack = []
        self.ackdat = []
        self.tcp_base = {}
        self.packet_times = []
        self.flow_start_time = None
        self.flow_last_time = None
        self.trans_depth = 0
        self.response_body_len = 0
        self.is_ftp_login = 0
        self.ftp_commands_count = 0
        self.http_methods_count = 0
        
    def get_flow_key(self, packet):
        
        return proto_service_map.proto_identify(packet)
    
    def process_raw_packet(self, raw_packet):
        """Process raw packet bytes and update feature trackers"""
        try:
            # Convert raw bytes to Scapy packet
            packet = Ether(raw_packet)
            
            # Get current timestamp
            current_time = time.time()
            print(f"........am in the class time:{current_time}............")
            flow_key = self.get_flow_key(packet)
            if not flow_key:
                print(f"..........not flow key: {flow_key}..................")
                return None
                
            # Check if this is a new flow
            if flow_key != self.current_flow_key:
                print(".............flow_key != self.current_flow_key is true..................")
                if self.current_flow_key:  # Save features for previous flow
                    print("..............if self.current_flow_key...not empty so get_features() callled............")
                    yield self.get_features()
                
                self.current_flow_key = flow_key
                self.reset_session_trackers()
                self.packet_counter = 0
                self.flow_start_time = current_time
                self.connection_stats[flow_key]['count']+=1
                print(f"........................elf.connection_stats[flow_key]['count']= {self.connection_stats[flow_key]['count']}...................")
            
            # Increment packet counter for current flow
            self.packet_counter += 1   
            print(f".................self.packet_counter: {self.packet_counter}..............................") 
            self.flow_last_time = current_time
            self.packet_times.append(current_time)
            # Only yield features after 5 packets
            if self.packet_counter % 5==0:
                print(f"....................if self.packet_counter % 5==0 satisfied : let's get_features() extract...............")
                yield self.get_features()
            
            # Update basic packet counts and sizes
            if IP in packet:
                if packet[IP].src == flow_key[0]:  # Source is originator
                    self.src_pkts += 1
                    self.src_bytes += len(packet)
                    if TCP in packet and packet[TCP].flags & 0x08:  # PSH flag
                        self.src_loss += packet[TCP].seq - self.tcp_base.get('src_seq', packet[TCP].seq)
                    self.tcp_base['src_seq'] = packet[TCP].seq if TCP in packet else 0
                else:
                    self.dst_pkts += 1
                    self.dst_bytes += len(packet)
                    if TCP in packet and packet[TCP].flags & 0x08:  # PSH flag
                        self.dst_loss += packet[TCP].seq - self.tcp_base.get('dst_seq', packet[TCP].seq)
                    self.tcp_base['dst_seq'] = packet[TCP].seq if TCP in packet else 0
            
            # Calculate inter-arrival times and jitter
            if self.last_timestamp:
                delta = current_time - self.last_timestamp
                if packet[IP].src == flow_key[0]:  # Source packet
                    self.src_interarrival.append(delta)
                    if len(self.src_interarrival) > 1:
                        jitter = abs(delta - self.src_interarrival[-2])
                        self.src_jitter.append(jitter)
                else:  # Destination packet
                    self.dst_interarrival.append(delta)
                    if len(self.dst_interarrival) > 1:
                        jitter = abs(delta - self.dst_interarrival[-2])
                        self.dst_jitter.append(jitter)
            self.last_timestamp = current_time
            
            # TCP specific features
            if TCP in packet:
                # Window sizes
                if packet[IP].src == flow_key[0]:
                    self.src_window.append(packet[TCP].window)
                else:
                    self.dst_window.append(packet[TCP].window)
                
                # TCP timestamps for RTT calculation
                if packet[TCP].flags & 0x02:  # SYN
                    self.tcp_base['syn'] = current_time
                elif packet[TCP].flags & 0x12:  # SYN-ACK
                    if 'syn' in self.tcp_base:
                        self.synack.append(current_time - self.tcp_base['syn'])
                elif packet[TCP].flags & 0x10:  # ACK
                    if 'syn' in self.tcp_base and len(self.synack) > 0:
                        self.ackdat.append(current_time - self.tcp_base['syn'] - self.synack[-1])
                
                # TCP RTT estimation
                if packet[TCP].options and any(opt[0] == 'Timestamp' for opt in packet[TCP].options):
                    for opt in packet[TCP].options:
                        if opt[0] == 'Timestamp':
                            ts_val, ts_ecr = opt[1]
                            if packet[IP].src == flow_key[0]:  # Source packet
                                self.tcp_base['src_ts'] = ts_val
                                if 'dst_ts' in self.tcp_base:
                                    self.tcp_rtt.append((ts_val - self.tcp_base['dst_ts']) / 1000.0)
                            else:  # Destination packet
                                self.tcp_base['dst_ts'] = ts_val
                                if 'src_ts' in self.tcp_base:
                                    self.tcp_rtt.append((ts_val - self.tcp_base['src_ts']) / 1000.0)
            
            # Application layer features
            if TCP in packet and Raw in packet:
                payload = str(packet[Raw].load)
                
                # FTP features
                if packet[TCP].dport == 21 or packet[TCP].sport == 21:
                    if 'USER' in payload.upper():
                        self.is_ftp_login = 1
                    if any(cmd in payload.upper() for cmd in ['RETR', 'STOR', 'LIST', 'PWD']):
                        self.ftp_commands_count += 1
                
                # HTTP features
                if packet[TCP].dport == 80 or packet[TCP].sport == 80:
                    if HTTPRequest in packet:
                        self.http_methods_count += 1
                        self.trans_depth += 1
                    if 'Content-Length:' in payload:
                        try:
                            self.response_body_len = int(payload.split('Content-Length:')[1].split('\r\n')[0].strip())
                        except:
                            pass
            
        except Exception as e:
            print(f"Error processing packet: {e}")
            return None

    def get_features(self):
        global feature_ID
        feature_ID+=1
        """Calculate and return all UNSW-NB15 features for the current flow"""
        print(".............I'm in the feature extraction..........................")
        if not self.current_flow_key or not self.flow_start_time:
            return None
        print(".................passed the self.current_flow_key empty checker in get_features........................")    
        dur = self.flow_last_time - self.flow_start_time
        proto = self.current_flow_key[4]  # 
        service = proto_service_map.service_ext(self.current_flow_key)
         # Protocol-specific processing
        if proto == 'tcp':
            state = self._get_tcp_state()  # Implement TCP state detection
        elif proto == 'udp':
            state = 'INT'  # UDP is connectionless
        else:
            state = 'INT'
        
        # Calculate rate if duration > 0
        rate = (self.src_pkts + self.dst_pkts) / dur if dur > 0 else 0
        
        # Calculate mean inter-arrival times
        sinpkt = np.mean(self.src_interarrival) if self.src_interarrival else 0
        dinpkt = np.mean(self.dst_interarrival) if self.dst_interarrival else 0
        
        # Calculate jitter
        sjit = np.mean(self.src_jitter) if self.src_jitter else 0
        djit = np.mean(self.dst_jitter) if self.dst_jitter else 0
        
        # Calculate window sizes
        swin = np.mean(self.src_window) if self.src_window else 0
        dwin = np.mean(self.dst_window) if self.dst_window else 0
        
        # Calculate TCP RTT metrics
        tcprtt = np.mean(self.tcp_rtt) if self.tcp_rtt else 0
        synack_val = np.mean(self.synack) if self.synack else 0
        ackdat_val = np.mean(self.ackdat) if self.ackdat else 0
        
        # Calculate connection tracking features
        ct_srv_src = self.connection_stats[self.current_flow_key]['count']
        ct_state_ttl = 1  # Simplified
        ct_dst_ltm = 1    # Simplified
        ct_src_dport_ltm = 1  # Simplified
        ct_dst_sport_ltm = 1  # Simplified
        ct_dst_src_ltm = 1    # Simplified
        ct_src_ltm = 1        # Simplified
        ct_srv_dst = 1        # Simplified
        print(".............I'm in the feature extraction")
        # Build the feature dictionary
        features = {
            #'id': hash(self.current_flow_key) % (2**32),  # Create a unique ID
            'id': feature_ID,
            'dur': dur,
            'proto': proto,
            'service': service,
            'state': state,
            'spkts': self.src_pkts,
            'dpkts': self.dst_pkts,
            'sbytes': self.src_bytes,
            'dbytes': self.dst_bytes,
            'rate': rate,
            'sttl': 64,  # Default TTL
            'dttl': 64,  # Default TTL
            'sload': (self.src_bytes * 8) / dur if dur > 0 else 0,
            'dload': (self.dst_bytes * 8) / dur if dur > 0 else 0,
            'sloss': self.src_loss,
            'dloss': self.dst_loss,
            'sinpkt': sinpkt,
            'dinpkt': dinpkt,
            'sjit': sjit,
            'djit': djit,
            'swin': swin,
            'stcpb': self.src_bytes,
            'dtcpb': self.dst_bytes,
            'dwin': dwin,
            'tcprtt': tcprtt,
            'synack': synack_val,
            'ackdat': ackdat_val,
            'smean': self.src_pkts // max(1, (self.src_pkts + self.dst_pkts)),
            'dmean': self.dst_pkts // max(1, (self.src_pkts + self.dst_pkts)),
            'trans_depth': self.trans_depth,
            'response_body_len': self.response_body_len,
            'ct_srv_src': ct_srv_src,
            'ct_state_ttl': ct_state_ttl,
            'ct_dst_ltm': ct_dst_ltm,
            'ct_src_dport_ltm': ct_src_dport_ltm,
            'ct_dst_sport_ltm': ct_dst_sport_ltm,
            'ct_dst_src_ltm': ct_dst_src_ltm,
            'is_ftp_login': self.is_ftp_login,
            'ct_ftp_cmd': self.ftp_commands_count,
            'ct_flw_http_mthd': self.http_methods_count,
            'ct_src_ltm': ct_src_ltm,
            'ct_srv_dst': ct_srv_dst,
            'is_sm_ips_ports': 1 if self.current_flow_key[0] == self.current_flow_key[1] else 0,
            #'attack_cat': 'Normal',  # Default to normal, would be set by classifier
            #'label': 0              # Default to benign (0), would be set by classifier
        }
        print(features)
        
        return features
    def _get_tcp_state(self):
    
        if self.tcp_flags & 0x04:  # RST (Reset)
            return 'RST'
        elif self.tcp_flags & 0x01:  # FIN (Finish)
            return 'FIN'
        elif self.tcp_flags & 0x02:  # SYN (Synchronize)
            return 'INT'  # Connection initialization
        elif self.tcp_flags & 0x10:  # ACK (Acknowledgment)
            return 'ACC'  # Connection accepted
        elif self.tcp_flags & 0x08:  # PSH (Push)
            return 'CON'  # Data transfer in progress
        elif self.tcp_flags & 0x20:  # URG (Urgent)
            return 'REQ'  # Request in progress
        elif self.tcp_flags == 0x00:  # No flag set
            return 'CLO'  # Connection closed or idle
        else:
            return 'INT'  # Unknown state
    

#Create a single extractor instance globally 
extractor= UNSWFeatureExtractor()

def process_raw_packets(packet_data, extractor):
    """Process raw packet bytes (already converted from ctypes)"""
    print("...................in the process_raw_packets() function....................")
    features_list = []
    try:
        # Process the packet bytes directly
        for features in extractor.process_raw_packet(packet_data):
            print(".....in to the if feature ................")
            if features:
                features_list.append(features)
                print(f".............features: {features}..............")
        
        return pd.DataFrame(features_list) if features_list else pd.DataFrame()
    except Exception as e:
        print(f"Feature extraction error: {e}")
        return pd.DataFrame()
def packet_handler(packet_ptr, packet_len):
    """Function to process raw network packets from C"""
    try:
        # Convert ctypes pointer to Python bytes
        packet_data = bytes(ctypes.string_at(packet_ptr, packet_len))
        
        # Now process the packet_data (bytes object)
        feature_df = process_raw_packets(packet_data, extractor)
        print(feature_df)
        if not feature_df.empty:
            # Save extracted features to CSV
            save_to_csv(feature_df)
            preprocessed_feature=model_test.preprocess_features(feature_df)
            model_test.feature_labeling(preprocessed_feature)
            print(".............Successfully processed packet...............")
            # Do something with the features
            return True
        return False
    except Exception as e:
        print(f"Error processing packet: {e}")
        return False
def save_to_csv(feature_df, filename="captured_packets_feature.csv"):
    """Save extracted features to a CSV file, appending new data."""
    try:
        # Check if file exists to decide whether to write header
        file_exists = os.path.isfile(filename)

        # Append the feature DataFrame to the CSV file
        feature_df.to_csv(filename, mode='a', index=False, header=not file_exists)

        print(f"Successfully saved {len(feature_df)} packets to {filename}")
    except Exception as e:
        print(f"Error saving to CSV: {e}")