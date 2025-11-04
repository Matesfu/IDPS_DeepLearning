import os
import ctypes
import ipaddress

def is_private(ip_str):
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return False

def prev_system(ip_addr):
    if ctypes.windll.shell32.IsUserAnAdmin():
        os.system(f'netsh advfirewall firewall add rule name="BlockMalicious_{ip_addr}_IN" dir=in action=block remoteip={ip_addr}')
        os.system(f'netsh advfirewall firewall add rule name="BlockMalicious_{ip_addr}_OUT" dir=out action=block remoteip={ip_addr}')
        return True
    else:
        print("the app is not running as adminstrator")
        return False

def block_external_traffic(flow_tuple, messsagebox_queue, blocked_queue):
    src_ip, dst_ip= flow_tuple[0], flow_tuple[1]

    ip_to_block= None
    if not is_private(src_ip):
        ip_to_block= src_ip
    elif not is_private(dst_ip):
        ip_to_block= dst_ip
    
    if ip_to_block:
        print(f"[BlockThread] Blocking external IP: {ip_to_block}")
        bool_val=prev_system(ip_to_block)
        if (bool_val == False):
            #send messge to the message box that say's run as adminstration
            messsagebox_queue.put("RUN_ADMINSTRATOR")
            return
        blocked_queue.put({
                        'src_ip': flow_tuple[0],
                        'dst_ip': flow_tuple[1],
                        'src_port': flow_tuple[2],
                        'dst_port': flow_tuple[3],
                        'protocol': flow_tuple[4],
                    })
    else:
        print("[BlockThread] Both IPs are local; no action taken.")

def remove_block(ip_addr):
    if ctypes.windll.shell32.IsUserAnAdmin():
        # Delete rule by name and remote IP
        command1 = f'netsh advfirewall firewall delete rule name="BlockMalicious_{ip_addr}_IN'
        command2= f'netsh advfirewall firewall delete rule name="BlockMalicious_{ip_addr}_OUT'
        os.system(command1)
        os.system(command2)
        return True
    else:
        print("The app is not running as administrator.")
        return False