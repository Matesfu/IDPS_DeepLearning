
from scapy.all import *
from scapy.all import Ether
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP


from scapy.all import Raw
def proto_identify(packet):
    """Create a unique key for each flow, including Layer 2 protocols like ARP and IPv6."""
    
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        proto = packet[IP].proto

        # Map protocol number to name
        proto_name = _get_ipv4_proto_name(proto)

        src_port = 0
        dst_port = 0
        if TCP in packet:
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
        elif UDP in packet:
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport

        # Standard 5-tuple flow key
        return (src_ip, dst_ip, src_port, dst_port, proto_name)

    elif ARP in packet:
        # Extract ARP-specific fields
        src_ip = packet[ARP].psrc
        dst_ip = packet[ARP].pdst
        proto_name = "arp"

        return (src_ip, dst_ip, 0, 0, proto_name)

    elif IPv6 in packet:
        # Extract IPv6-specific fields
        src_ip = packet[IPv6].src
        dst_ip = packet[IPv6].dst
        proto = packet[IPv6].nh  # Next Header field in IPv6
        proto_name = _get_ipv6_proto_name(proto)

        src_port = 0
        dst_port = 0
        if TCP in packet:
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
        elif UDP in packet:
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport

        return (src_ip, dst_ip, src_port, dst_port, proto_name)

    elif Ether in packet:
        # Handle other Ethernet types
        eth_type = packet[Ether].type
        
        proto_name = eth_proto_map.get(eth_type, "-")

        return ("-", "-", 0, 0, proto_name)  # No IP information available

    return None
   
def _get_ipv6_proto_name(proto_num):
        
        return ipv6_proto_map.get(proto_num, "-")
def _get_ipv4_proto_name(proto_num):
        
        return ipv4_proto_map.get(proto_num, "-")

def service_ext(flow_key):
    """
    Extracts the service name based on source or destination port.

    Args:
        flow_key (tuple): A tuple containing flow information, where
                          flow_key[2] is the destination port and
                          flow_key[3] is the source port.

    Returns:
        str: The identified service name or 'other' if not recognized.
    """
    dst_port = flow_key[2]
    src_port = flow_key[3]


    if dst_port in port_service_map:
        return port_service_map[dst_port]
    elif src_port in port_service_map:
        # Check if the source port is a well-known service port
        # This can happen when the current machine initiates a connection
        return port_service_map[src_port]
    else:
        return '-' # Using '-' as per the dataset for unknown/no service
    
port_service_map = {
        80: 'http',
        443: 'ssl',
        21: 'ftp-data',  # Assuming active FTP data connection
        20: 'ftp-data',  # Assuming passive FTP data connection
        21: 'ftp',       # FTP control connection
        25: 'smtp',
        110: 'pop3',
        53: 'dns',
        161: 'snmp',
        67: 'dhcp',      # DHCP server
        68: 'dhcp',      # DHCP client
        194: 'irc',
        1812: 'radius',   # RADIUS authentication
        1813: 'radius',   # RADIUS accounting
        22: 'ssh',
    }
eth_proto_map = {
            0x0800: "ip",        # Internet Protocol v4 (commonly listed as 'ip')
            0x0806: "arp",       # Address Resolution Protocol
            0x86DD: "ipv6",      # Internet Protocol v6
            0x0600: "xns-idp",  # Xerox Network Systems IDP
            0x22F0: "apple-talk", # AppleTalk
            0x8137: "ipx",       # Internetwork Packet Exchange
            0x8847: "mpls",      # Multiprotocol Label Switching (often a general 'mpls' in datasets)
            0x8848: "mpls",      # Assuming both unicast and multicast might be labeled as 'mpls'
            0x8863: "pppoe",     # PPP over Ethernet (often a general 'pppoe')
            0x8864: "pppoe",     # Assuming both discovery and session might be labeled 'pppoe'
            0x8100: "vlan",      # VLAN tagging
            0x88A8: "qinq",      # QinQ tagging
            0x88CC: "lldp",      # Link Layer Discovery Protocol
            0x892F: "fcoe",      # Fibre Channel over Ethernet
            0x893A: "wlan",      # Wake-on-LAN (might be abbreviated as 'wlan')
            0x9000: "eth-ctrl",  # Ethernet Flow Control (might be abbreviated)
            0x891D: "ptp",       # Precision Time Protocol
        }
ipv4_proto_map = {
    1: 'icmp',
    2: 'igmp',
    6: 'tcp',
    17: 'udp',
    88: 'eigrp',
    89: 'ospf',
    132: 'sctp',
    47: 'gre',
    3: 'ggp',
    4: 'ip',         # IP-in-IP Encapsulation
    94: 'ipnip',      # IP-within-IP Encapsulation
    18: 'st2',
    20: 'argus',
    16: 'chaos',
    8: 'egp',
    14: 'emcon',
    15: 'nvp',
    12: 'pup',
    115: 'xnet',
    46: 'rsvp',
    78: 'ttp',
    81: 'vmtp',
    83: 'vines',
    85: 'nsfnet-igp',
    86: 'dgp',
    112: 'sprite-rpc',
    118: 'vrrp',
    119: 'pgm',
    136: 'rsvp-e2e-ignore', # Related to RSVP
    137: 'mobile',
    138: 'tlsp',
    139: 'skip',
    142: 'idrp',
    143: 'mhrp',
    144: 'i-nlsp',
    145: 'rvd',
    146: 'rdp',
    147: 'idpr',
    148: 'idpr-cmtp',
    149: 'tp++',
    51: 'mobile',     # Also used for Mobile IP
    54: 'narp',
    62: 'cftp',
    64: 'sat-expak',
    65: 'kryptolan',
    66: 'rvd',        # Also used for RVD
    69: 'sat-mon',
    70: 'visa',
    71: 'ipcv',
    73: 'cpnx',
    76: 'mfe-nsp',
    77: 'merit-inp',
    79: '3pc',
    80: 'ddp',
    82: 'tcf',
    84: 'crtp',
    90: 'mhrp',     # Also used for MHRP
    91: 'i-nlsp',    # Also used for I-NLSP
    92: 'pipe',
    93: 'sccopmce',
    95: 'aes-sp3-d',
    96: 'etherip',
    97: 'encap',
    98: 'pri-enc',
    99: 'pim',
    100: 'aris',
    101: 'a/n',
    102: 'ipcomp',
    103: 'snp',
    104: 'ipx-n-ip',
    105: 'pgm',
    106: 'ipip',       # Also used for IP-in-IP
    107: 'sdrp',
    111: 'l2tp',
    116: 'qnx',
    117: 'ddp',       # Also used for DDP
    120: 'sm',
    121: 'smp',
    122: 'isis',
    123: 'ptp',
    124: 'fire',
    125: 'crtp',     # Also used for CRTP
    126: 'crudp',
    127: 'sccopmce', # Also used for SCCoPMCE
    128: 'iplt',
    130: 'sps',
    131: 'fc',
    133: 'rsrvp-e2e-ignore', # Another related to RSVP
    134: 'mobility-header', # Related to Mobile IP
    135: 'hip',         # Host Identity Protocol
    253: 'experimentation-1', # Reserved for experimentation
    254: 'experimentation-2', # Reserved for experimentation
    255: 'raw',         # Raw IP packets
    5: 'st',          # Stream Protocol
    7: 'cbt',
    9: 'igp',
    10: 'bbn-rcc',
    11: 'nvp-ii',
    13: 'cphb',
    15: 'cxns',
    19: 'mux',
    21: 'hmp',
    22: 'prm',
    23: 'xns-idp',    # Also listed as 0x0600 EtherType
    24: 'trp',
    26: 'srp',
    27: 'iso-ip',
    28: 'stp',
    30: 'exPak',
    31: 'kryptolan',  # Also listed as 65
    32: 'rvd',        # Also listed as 66 and 145
    33: 'ippc',       # Also listed as 64
    34: 'uns',
    35: 'unas',      # Also listed as 114
    36: 'fc',         # Also listed as 131
    37: 'idpr',      # Also listed as 147
    38: 'ddx',
    39: 'ifmp',      # Also listed as 99
    40: 'xns-ch',
    42: 'idpr-cmtp', # Also listed as 148
    49: 'swipe',
    52: 'visa',      # Also listed as 70
    53: 'mfe-nsp',   # Also listed as 76
    56: 'skip',      # Also listed as 139
    61: 'any',
    63: 'sat-mon',   # Also listed as 69
    67: 'secure-vmtp',
    68: 'ttp',       # Also listed as 78
    72: 'iso-tp4',
    74: 'secure-vmtp', # Also listed as 67
    75: 'ipcv',      # Also listed as 71
    77: 'sccopmce',  # Also listed as 93 and 127
    87: 'ospf',      # Also listed as 89
    97: 'etherip',   # Also listed as 96
    100: 'pim',       # Also listed as 103
    101: 'a/n',       # Also listed as 101
    102: 'ipcomp',    # Also listed as 102
    107: 'pgm',       # Also listed as 119
    129: 'ipcv-rsv',
    135: 'wb-expak',
    138: 'fc',        # Also listed as 36 and 131
    147: 'sat-expak', # Also listed as 64
    151: 'tlsp',      # Also listed as 138
    224: 'wesp',
    225: 'rohc',
}

ipv6_proto_map = {
    58: 'ipv6-icmp',  # ICMP for IPv6
    59: 'ipv6-nonxt', # No Next Header for IPv6
    60: 'ipv6-opts',  # IPv6 Hop-by-Hop Options
    41: 'ipv6',       # IPv6 encapsulation (protocol number when encapsulated in IPv4)
    43: 'ipv6-route', # IPv6 Routing Header (protocol number when next header in IPv6)
    44: 'ipv6-frag',  # IPv6 Fragmentation Header (protocol number when next header in IPv6)
    0: 'hopopt',      # IPv6 Hop-by-Hop Option (protocol number when next header in IPv6)
}

feature = {                             # int
    'dur': 0.0,                           # float
    'proto': '',                          # str
    'service': '',                        # str
    'state': '',                          # str
    'spkts': 0,                           # int
    'dpkts': 0,                           # int
    'sbytes': 0,                          # int
    'dbytes': 0,                          # int
    'rate': 0.0,                          # float
    'sttl': 0,                            # int
    'dttl': 0,                            # int
    'sload': 0.0,                         # float
    'dload': 0.0,                         # float
    'sloss': 0,                           # int
    'dloss': 0,                           # int
    'sinpkt': 0.0,                        # float
    'dinpkt': 0.0,                        # float
    'sjit': 0.0,                          # float
    'djit': 0.0,                          # float
    'swin': 0,                            # int
    'stcpb': 0,                           # int
    'dtcpb': 0,                           # int
    'dwin': 0,                            # int
    'tcprtt': 0.0,                        # float
    'synack': 0.0,                        # float
    'ackdat': 0.0,                        # float
    'smean': 0,                           # int
    'dmean': 0,                           # int
    'trans_depth': 0,                     # int
    'response_body_len': 0,               # int
    'ct_srv_src': 0,                      # int
    'ct_state_ttl': 0,                    # int
    'ct_dst_ltm': 0,                      # int
    'ct_src_dport_ltm': 0,                # int
    'ct_dst_sport_ltm': 0,                # int
    'ct_dst_src_ltm': 0,                  # int
    'is_ftp_login': 0,                    # int (binary)
    'ct_ftp_cmd': 0,                      # int
    'ct_flw_http_mthd': 0,                # int
    'ct_src_ltm': 0,                      # int
    'ct_srv_dst': 0,                      # int
    'is_sm_ips_ports': 0                  # int (binary)
}
