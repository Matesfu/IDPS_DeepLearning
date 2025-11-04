import wmi

def list_interfaces():
    w = wmi.WMI()
    for interface in w.Win32_NetworkAdapter():
        if interface.NetConnectionID:
            print(f"{interface.NetConnectionID} -> {interface.GUID}")

list_interfaces()