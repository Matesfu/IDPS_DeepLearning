import numpy as np
import time
from scapy.all import Ether
from scapy.layers.inet6 import IPv6
from scapy.layers.inet import IP, TCP
from scapy.layers.http import HTTPRequest
from collections import defaultdict, deque
from scapy.packet import Raw  # This imports the Raw layer
import proto_service_map
import pandas as pd
from collections import deque
from multiprocessing import Manager, Queue
#tuple_hold_queue= deque()

class FlowAnalyzer:
    FLOW_TIMEOUT = 60
    
    def __init__(self, time_out=60):
        self.flows = {}
        self.previous_timestamps = {}
        self.time_out = time_out
        self.FTP_COMMANDS = {"USER", "PASS", "LIST", "RETR", "STOR", "CWD", "PWD", "QUIT", "TYPE"}
        self.HTTP_METHODS = {"GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "CONNECT", "TRACE", "PATCH"}
        # New connection tracking attributes
        self.conn_tracker = {
            'src_service': defaultdict(lambda: {'count': 0, 'last_time': 0}),
            'dst_service': defaultdict(lambda: {'count': 0, 'last_time': 0}),
            'src_dport': defaultdict(lambda: {'count': 0, 'last_time': 0}),
            'dst_sport': defaultdict(lambda: {'count': 0, 'last_time': 0}),
            'src_dst': defaultdict(lambda: {'count': 0, 'last_time': 0})
        }
        
        # Protocol analysis state
        self.ftp_state = defaultdict(lambda: {'commands': set(), 'login_attempt': False})
        self.http_state = defaultdict(set)

    def process_packet(self, packet, id):
        flow_key = proto_service_map.proto_identify(packet)
        length = len(packet)
        
        # New: Update connection tracking before processing
        self._update_connection_tracking(packet, flow_key)
        
        # Existing flow timeout check
        #self.check_completed_flows()

        if flow_key not in self.flows:
            swapped_flow_key = (flow_key[1], flow_key[0], flow_key[3], flow_key[2], flow_key[4])
            
            if swapped_flow_key in self.flows:
                # Existing backward flow processing...
                id_accumulate[swapped_flow_key].append(id)
                flow = self.flows[swapped_flow_key]
                # [Previous backward direction code remains the same]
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
                # New: TCP timing measurements
                if flow_key[4] == 'tcp':
                    self._process_tcp_timings(flow, packet)
                
                # New: Protocol analysis
                self._analyze_protocols(flow, packet, swapped_flow_key)
                if TCP in packet:
                    self._update_flow_state(flow, packet)
                else:
                    flow['state']= 'INT' 
                return
            """tuple_hold_queue.append({
                "src_ip": flow_key[0],
                "dst_ip": flow_key[1],
                "src_port": flow_key[2],
                "dst_port": flow_key[3],
                "protocol": flow_key[4],
                "status": "detecting"
            })"""
            # Initialize new flow
            self.flows[flow_key] = {
                "flow_packet":[],
                "total_len": [], "spkts": 0, "dpkts": 0, "sbytes": 0, "dbytes": 0, "sttl": 0, "dttl": 0, "sinpkt": 0, "dinpkt": 0,
                "ct_state_ttl": 0, "start_time": packet.time, "last_seen": packet.time, "ack_flag_cnt":0, "syn_flag_cnt": 0, "fin_flag_cnt": 0, 
                "rst_flag_cnt": 0, "psh_flag_cnt": 0, "urg_flag_cnt": 0, "init_win_bytes_fwd": 0, "init_win_bytes_bwd": 0, "flow_duration": 0,
                "total_fwd_packets": 0, "total_bwd_packets": 0, "total_length_fwd_packets": 0, "total_length_bwd_packets": 0, "fwd_packet_length_max": 0, 
                "fwd_packet_length_min": float('inf'), "bwd_packet_length_max": 0, "bwd_packet_length_min": float('inf'),  "flow_iat_max": 0, "flow_iat_min": float('inf'),
                "fwd_times": [], "bwd_times": [], "state":"", "tcp_timings": {}, "tcprtt":0, "synack": 0, "ackdat": 0,
                # Add new tracking fields
                "ct_state": "NEW",
                "ct_history": deque(maxlen=10),
                "tcp_timings": {},
                "protocol_features": {}
            }
            id_accumulate[flow_key]= []

        # Existing forward flow processing...
        flow = self.flows[flow_key]
        id_accumulate[flow_key].append(id)
        # [Previous forward direction code remains the same]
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
        # New: TCP timing measurements
        if flow_key[4] == 'tcp':
            self._process_tcp_timings(flow, packet)
        
        # New: Protocol analysis
        self._analyze_protocols(flow, packet, flow_key)
        if TCP in packet:
            self._update_flow_state(flow, packet)
        else:
            flow['state']= 'INT' 
                
    # New helper methods ==============================================
    def ttl_extract(self, packet):
        if IP in packet:
            return packet[IP].ttl
        elif IPv6 in packet:
            return packet[IPv6].hlim
        else:
            return 0

    def _update_connection_tracking(self, packet, flow_key):
        """Update all connection tracking features"""
        src, dst, sport, dport, proto = flow_key
        service = (dport, proto)
        
        # Update source->service tracking
        src_service_key = (src, service)
        self.conn_tracker['src_service'][src_service_key]['count'] += 1
        self.conn_tracker['src_service'][src_service_key]['last_time'] = packet.time
        
        # Update destination->service tracking
        dst_service_key = (dst, service)
        self.conn_tracker['dst_service'][dst_service_key]['count'] += 1
        self.conn_tracker['dst_service'][dst_service_key]['last_time'] = packet.time
        
        # Update other connection tracking dimensions
        self.conn_tracker['src_dport'][(src, dport)]['count'] += 1
        self.conn_tracker['src_dport'][(src, dport)]['last_time'] = packet.time
        
        self.conn_tracker['dst_sport'][(dst, sport)]['count'] += 1
        self.conn_tracker['dst_sport'][(dst, sport)]['last_time'] = packet.time
        
        self.conn_tracker['src_dst'][(src, dst)]['count'] += 1
        self.conn_tracker['src_dst'][(src, dst)]['last_time'] = packet.time

    def _process_tcp_timings(self, flow, packet):
        """Calculate TCP-specific timing features"""
        tcp = packet[TCP]
        
        # SYN/SYN-ACK timing for RTT estimation
        if tcp.flags.S and not tcp.flags.A:  # SYN
            flow['tcp_timings']['syn_time'] = packet.time

        elif tcp.flags.S and tcp.flags.A:  # SYN-ACK
            if 'syn_time' in flow['tcp_timings']:
                flow['synack'] = packet.time - flow['tcp_timings']['syn_time']
                flow['tcp_timings']['synack_time'] = packet.time

        elif tcp.flags.A and not tcp.flags.S:  # ACK
            if 'synack_time' in flow['tcp_timings']:
                flow['ackdat'] = packet.time - flow['tcp_timings']['synack_time']
                flow['tcprtt'] = flow['synack'] + flow['ackdat']

    def _analyze_protocols(self, flow, packet, flow_key):
        """Analyze application layer protocols"""
        # FTP analysis
        if packet.haslayer(TCP) and packet[TCP].dport == 21 and packet.haslayer(Raw):
            try:
                payload = str(packet[Raw].load)
                if 'USER' in payload or 'PASS' in payload:
                    flow['is_ftp_login'] = 1
                if any(cmd in payload for cmd in ['USER', 'PASS', 'RETR', 'STOR']):
                    flow['ct_ftp_cmd'] = len(self.ftp_state[flow_key]['commands'])
            except:
                pass
        
        # HTTP analysis
        elif packet.haslayer(TCP) and packet[TCP].dport == 80:
            if packet.haslayer(HTTPRequest):
                method = packet[HTTPRequest].Method.decode()
                flow['ct_flw_http_mthd'] = len(self.http_state[flow_key])
    def _update_flow_state(self, flow, packet):
        if TCP in packet:
            tcp = packet[TCP]
            
            # State transition logic
            if tcp.flags.S and not tcp.flags.A:  # SYN packet
                if flow['state'] in [None, 'INT']:  # New flow
                    flow['state'] = 'REQ'
                    
            elif tcp.flags.S and tcp.flags.A:  # SYN-ACK
                if flow['state'] == 'REQ':
                    flow['state'] = 'RSP'
                    
            elif tcp.flags.A and not tcp.flags.S:  # Pure ACK
                if flow['state'] == 'RSP':
                    flow['state'] = 'EST'
                    
            elif tcp.flags.F:  # FIN packet
                flow['state'] = 'FIN'
                
            elif tcp.flags.R:  # RST packet
                flow['state'] = 'RST'
                
            # Timeout detection
            elif (packet.time - flow['last_seen']) > 30:
                flow['state'] = 'INT'
                
            # Data transfer detection
            elif len(packet[TCP].payload) > 0:
                if flow['state'] == 'EST':
                    flow['state'] = 'CON'

    def feature_extract(self, completed_flow, key):
        src, dst, sport, dport, proto = key
        flow = completed_flow[key]
        new_feature= {}
        new_feature= proto_service_map.feature
        # Existing feature calculations...
        # [Previous feature_extract code remains the same]
        # Compute derived features
        total_len= flow["total_len"]
        start_time = flow["start_time"]
        end_time = flow["last_seen"]
        duration = end_time - start_time if end_time > start_time else 0.000001
            # Timing & Basic Stats
        new_feature["dur"] = duration
        new_feature["spkts"] = flow.get("spkts", 0)
        new_feature["dpkts"] = flow.get("dpkts", 0)
        new_feature["sbytes"] = flow.get("sbytes", 0)
        new_feature["dbytes"] = flow.get("dbytes", 0)
        new_feature["rate"] = (flow["sbytes"] + flow["dbytes"]) / duration

        # sload & dload
        new_feature["sload"] = flow["sbytes"] / duration
        new_feature["dload"] = flow["dbytes"] / duration

        # Mean packet size
        new_feature["smean"] = flow["sbytes"] / flow["spkts"] if flow["spkts"] else 0
        new_feature["dmean"] = flow["dbytes"] / flow["dpkts"] if flow["dpkts"] else 0

        # TTL
        new_feature["sttl"] = flow.get("ttl_fwd", 0)
        new_feature["dttl"] = flow.get("ttl_bwd", 0)

        # Inter-arrival Time (IAT)
        fwd_iats = flow["fwd_times"]
        bwd_iats = flow["bwd_times"]

        if len(fwd_iats) > 1:
            diffs = np.diff(fwd_iats)
            new_feature["sinpkt"] = np.mean(diffs)
            new_feature["sjit"] = np.mean(np.abs(np.diff(diffs))) if len(diffs) > 1 else 0
        else:
            new_feature["sinpkt"] = 0
            new_feature["sjit"] = 0

        if len(bwd_iats) > 1:
            diffs = np.diff(bwd_iats)
            new_feature["dinpkt"] = np.mean(diffs)
            new_feature["djit"] = np.mean(np.abs(np.diff(diffs))) if len(diffs) > 1 else 0
        else:
            new_feature["dinpkt"] = 0
            new_feature["djit"] = 0

        # TCP timing fields
        """new_feature["tcprtt"] = flow["tcp_timings"]["rtt"]
        new_feature["synack"] = flow["tcp_timings"]["synack"]
        new_feature["ackdat"] = flow["tcp_timings"]["ackdat"]"""
        new_feature["tcprtt"] = flow["tcprtt"]
        new_feature["synack"] = flow["synack"]
        new_feature["ackdat"] = flow["ackdat"]

        # Window sizes
        new_feature["swin"] = flow.get("init_win_bytes_fwd", 0)
        new_feature["dwin"] = flow.get("init_win_bytes_bwd", 0)
        seq_base_fwd, seq_base_bwd= self.calculate_sequence_numbers(flow, src, dst)
        # TCP base sequence numbers (approximation)
        new_feature["stcpb"] = seq_base_fwd
        new_feature["dtcpb"] = seq_base_bwd
        
        # FTP/HTTP fields
        #new_feature["is_ftp_login"] = flow.get("is_ftp_login", 0)
        new_feature["is_ftp_login"] = self.calculate_is_ftp_login(flow)
        #new_feature["ct_ftp_cmd"] = flow.get("ftp_command_count", 0)
        new_feature["ct_ftp_cmd"] = self.calculate_ct_ftp_cmd(flow)
        #new_feature["ct_flw_http_mthd"] = flow.get("http_method_count", 0)
        new_feature["ct_flw_http_mthd"] = self.calculate_ct_flw_http_mthd(flow)
        new_feature["trans_depth"] = self.calculate_transaction_depth(flow)
        new_feature["response_body_len"] = self.calculate_response_body_length(flow)
        
        # Check if same IP and same port is used (source ↔ dest)
        new_feature["is_sm_ips_ports"] = 1 if src == dst and sport == dport else 0

        # LTM Counters from conn_tracker
        new_feature["ct_srv_src"] = self.conn_tracker["src_service"][(src, (dport, proto))]["count"]
        new_feature["ct_srv_dst"] = self.conn_tracker["dst_service"][(dst, (sport, proto))]["count"]
        new_feature["ct_src_ltm"] = self.conn_tracker["src_service"][(src, proto)]["count"]
        new_feature["ct_dst_ltm"] = self.conn_tracker["dst_service"][(dst, proto)]["count"]
        new_feature["ct_src_dport_ltm"] = self.conn_tracker["src_dport"][(src, dport, proto)]["count"]
        new_feature["ct_dst_sport_ltm"] = self.conn_tracker["dst_sport"][(dst, sport, proto)]["count"]
        new_feature["ct_dst_src_ltm"] = self.conn_tracker["src_dst"][(src, dst, proto)]["count"]
        #"is_sm_ips_ports" is remaining
       # Final protocol & service assignments
        new_feature["proto"] = key[4]
        new_feature["service"] = proto_service_map.service_ext(key)
        new_feature["state"] = flow.get("state", "INT")  
        #check this more
        new_feature['ct_state_ttl']= self.calculate_ct_state_ttl(flow)
        
        return new_feature
    # Existing methods remain unchanged ===============================
    def calculate_ct_state_ttl(self, flow):
        # Get state score (numeric representation)
        state_score = {
        'INT': 0,   # Interaction or Init
        'REQ': 1,   # Request
        'ACC': 2,   # Accept/Response
        'CON': 3,   # Connection Established
        'CLO': 4,   # Closed
        'FIN': 5,   # Finish (graceful)
        'RST': 6    # Reset (abrupt, suspicious)
        }.get(flow['state'], 0)  # default to 0 if state is unknown

        # Get TTL difference
        ttl_diff = flow.get('sttl', 64) - flow.get('dttl', 64)

        # Final calculation
        ct_state_ttl = state_score * abs(ttl_diff)

        return ct_state_ttl
    def calculate_sequence_numbers(self, flow, src, dst):
        # Initialize sequence numbers
        seq_base_fwd = None
        seq_base_bwd = None

        # Iterate over packets in the flow to find sequence numbers
        for packet in flow["flow_packet"]:
            if packet.haslayer(TCP):
                tcp = packet[TCP]

                # If the packet is part of the forward flow and the SYN flag is set
                if packet[IP].src == src and packet[IP].dst == dst:
                    if tcp.flags & 0x02:  # SYN flag is set
                        seq_base_fwd = tcp.seq
                        break  # Found the first SYN packet, store the seq_base_fwd

                # If the packet is part of the backward flow and the SYN-ACK flag is set
                if packet[IP].src == dst and packet[IP].dst == src:
                    if tcp.flags & 0x12:  # SYN + ACK flags are set (SYN-ACK)
                        seq_base_bwd = tcp.seq
                        break  # Found the first SYN-ACK packet, store the seq_base_bwd

        return seq_base_fwd, seq_base_bwd
    def calculate_transaction_depth(self, flow):
        trans_depth = 0
        
        # Track the number of requests and responses in the flow
        for packet in flow["flow_packet"]:
            if packet.haslayer(TCP):
                tcp = packet[TCP]
                
                # Check for HTTP requests (e.g., GET, POST)
                if packet.haslayer(Raw):
                    raw_data = packet[Raw].load
                    if b"GET" in raw_data or b"POST" in raw_data:
                        trans_depth += 1
                
                # Check for HTTP responses (e.g., 200 OK, 404 Not Found)
                if packet.haslayer(Raw):
                    raw_data = packet[Raw].load
                    if b"HTTP" in raw_data and b"200" in raw_data:
                        trans_depth += 1
        
        return trans_depth
    def calculate_response_body_length(self, flow):
        response_body_len = 0
        
        # Look for HTTP responses
        for packet in flow["flow_packet"]:
            if packet.haslayer(TCP):
                tcp = packet[TCP]
                
                # Check for HTTP responses (e.g., 200 OK, etc.)
                if packet.haslayer(Raw):
                    raw_data = packet[Raw].load
                    if b"HTTP" in raw_data and b"200" in raw_data:
                        # Find the start of the response body by locating the headers
                        if b"Content-Length" in raw_data:
                            # Extract Content-Length value
                            content_len_pos = raw_data.find(b"Content-Length")
                            content_length = int(raw_data[content_len_pos+16:content_len_pos+19])  # Example parsing
                            response_body_len += content_length
                        else:
                            # If no Content-Length, assume the rest of the packet is the body
                            response_body_len += len(raw_data)
        
        return response_body_len
    def calculate_is_ftp_login(self, flow):
        user_cmd_found = False
        pass_cmd_found = False

        for pkt in flow["flow_packet"]:
            if pkt.haslayer(TCP) and (pkt[TCP].sport == 21 or pkt[TCP].dport == 21):
                if pkt.haslayer(Raw):
                    payload = pkt[Raw].load.decode(errors='ignore')
                    if "USER" in payload:
                        user_cmd_found = True
                    if "PASS" in payload:
                        pass_cmd_found = True

        return int(user_cmd_found and pass_cmd_found) 

    def calculate_ct_ftp_cmd(self, flow):
        ftp_cmd_count = 0

        for pkt in flow["flow_packet"]:
            if pkt.haslayer(TCP) and (pkt[TCP].sport == 21 or pkt[TCP].dport == 21):
                if pkt.haslayer(Raw):
                    payload = pkt[Raw].load.decode(errors='ignore')
                    for line in payload.splitlines():
                        cmd = line.split(" ")[0].upper()
                        if cmd in self.FTP_COMMANDS:
                            ftp_cmd_count += 1

        return ftp_cmd_count
    

    def calculate_ct_flw_http_mthd(self, flow):
        http_method_count = 0

        for pkt in flow["flow_packet"]:
            if pkt.haslayer(TCP) and (pkt[TCP].sport == 80 or pkt[TCP].dport == 80):
                if pkt.haslayer(Raw):
                    payload = pkt[Raw].load.decode(errors='ignore')
                    first_word = payload.strip().split(" ")[0].upper()
                    if first_word in self.HTTP_METHODS:
                        http_method_count += 1

        return http_method_count


    """def _remove_expired_flows(self):
        current_time = time.time()
        for flow_key in list(self.flows.keys()):
            if current_time - self.flows[flow_key]["last_seen"] > self.time_out:
                self.check_completed_flows(flow_key)"""

    def check_completed_flows(self):
        current_time= time.time()
        completed_flows= {}
        feature_ext={}
        packets=[]
        key=()
        for flow_key, flow in list(self.flows.items()):
            if current_time - flow["last_seen"]>self.time_out:
                completed_flows[flow_key]= flow
                key= flow_key
                packets= flow["flow_packet"]
                del self.flows[flow_key]
        if completed_flows:        
            feature_ext=self.feature_extract(completed_flows, key)
            print(f"...........the key tuple is: {key}...............")

            return feature_ext, key, packets  
        return None, None, None
analyzer = FlowAnalyzer(time_out=20)
import ctypes
from model_test import feature_labeling, preprocess_features
"""def feature_extraction(packet_ptr, pkt_len):
    packet_data = bytes(ctypes.string_at(packet_ptr, pkt_len))
    packet= Ether(packet_data)
    analyzer.process_packet(packet)
    features_list= []
    completed_flows={}
    tuples=()
    packets=[]
    completed_flows, tuples, packets = analyzer.check_completed_flows()
    print(completed_flows)
    if completed_flows:
            features_list.append(completed_flows)
            group_packets[tuples]['packets']= packets
            group_packets[tuples]["features"]= completed_flows
            print(f"............group_packet:{group_packets[tuples]}..................")
            #print(f".............features: {features}..............")
    if features_list:
        flow_arranged=pd.DataFrame(features_list)
        print(flow_arranged)
        #print(flow_arranged)
        feature_final= preprocess_features(flow_arranged)
        label=feature_labeling(feature_final)
        group_packets[tuples]['label']= label
        return tuples, label
    return None, None"""
manager= None
group_packets = None  # Global dict to store flows by tuple
id_accumulate={}
def init_manager():
    global manager
    if manager is None:
        manager=Manager()
        global group_packets
        group_packets= manager.dict()
def feature_extraction(packet_data, id):
    # 1. Packet Processing
    init_manager()
    #packet_data = bytes(ctypes.string_at(packet_ptr, pkt_len))
    packet = Ether(packet_data)
    analyzer.process_packet(packet, id)
    
    # 2. Flow Completion Check
    completed_flows, flow_tuple, packets = analyzer.check_completed_flows()
    
    if not completed_flows:
        return None, None
    
    # 3. Store Completed Flow Data
    flow_data = {
        'packets': packets,
        'raw_features': completed_flows,
        'label': None,
        'id': id_accumulate[flow_tuple]
    }
    
    # 4. Feature Processing
    try:
        # Convert to DataFrame (handle single flow)
        flow_df = pd.DataFrame([completed_flows])  
        
        # Preprocess and label
        processed_features = preprocess_features(flow_df)
        label = feature_labeling(processed_features)
        
        # Update storage
        flow_data['label'] = label
        group_packets[flow_tuple] = flow_data
        
        return flow_tuple, label
        
    except Exception as e:
        print(f"Feature processing failed: {str(e)}")
        return None, None