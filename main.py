from multiprocessing import Process, Queue, Manager, Lock, Event, queues, Value
import ctypes
import threading
import time
import os
import tkinter as tk
from tkinter import ttk
mylib= ctypes.CDLL('./capture.dll')

packet_queue = Queue()
hold_queue= Queue()
tuple_hold_queue= Queue()

def clear_queue(q):
    while True:
        try:
            q.get_nowait()
        except queues.Empty:
            break

def python_callback(packet_ptr, pkt_len):
    print(f"the recieved byte is: {pkt_len}")
    #header_ext.header_extract(packet_ptr, pkt_len)
    packet_py = ctypes.string_at(packet_ptr, pkt_len)
    #packet_queue.put((packet_ptr, pkt_len))
    packet_queue.put(packet_py)
    remaining= packet_queue.qsize()
    print(f"//////////////queue_SIZE: {remaining}############")

CALLBACK_TYPE = ctypes.CFUNCTYPE(None, ctypes.POINTER(ctypes.c_ubyte), ctypes.c_int)
py_callback_func = CALLBACK_TYPE(python_callback)

mylib.start_pkt_capture.argtypes= [ctypes.c_char_p, ctypes.c_char_p, ctypes.CFUNCTYPE(None, ctypes.POINTER(ctypes.c_ubyte), ctypes.c_int)]
mylib.start_pkt_capture.restype= ctypes.c_int
mylib.list_interfaces.restype= ctypes.c_char_p
mylib.get_last_error.restype= ctypes.c_char_p
mylib.free_dynamic_memory.argtypes= (ctypes.c_char_p,)
mylib.packet_count.restype= ctypes.c_int
mylib.stop_capture.argtypes = []  # No arguments
mylib.stop_capture.restype = None  # Returns void

interfaces = []
def fetch_interfaces():
        global interfaces
        interfaces_c = mylib.list_interfaces()
        if not interfaces_c:
            error_message = mylib.get_last_error().decode('utf-8')
            #log_message(f"Error listing interfaces: {error_message}")
            return []
        # Split by newline and strip empty lines
        interfaces = interfaces_c.decode('utf-8').strip().split('\n')
        interfaces = [iface.strip() for iface in interfaces if iface.strip()]  # Clean empty lines
        print(interfaces)
        return interfaces
def capturing_c(selected_interface_queue, selected_filter_queue, exit_thread):
    filter_exp= selected_filter_queue.get()
    device_name= selected_interface_queue.get()
    if (device_name=="Select network Interface"):
         pass
        #messagebox.showerror("Missing Information", "please, give network interface")
    result= mylib.start_pkt_capture(device_name.encode("utf-8"), filter_exp, py_callback_func)
                    

def packet_processing(hold_queue, tuple_hold_queue, group_packets, id_var, id_queue_lock, packet_queue, exit_event, messsagebox_queue, blocked_queue):
    from packet_process import header_ext
    from packet_process import feature_ext_2

    while not exit_event.is_set():
            try:
                #packet_ptr, pkt_len = packet_queue.get()
                    if packet_queue.empty():
                         time.sleep(0.1)
                         continue
                    pkt_py= packet_queue.get()
                    remaining= packet_queue.qsize()
                    print(f"**********Packets in queue: {remaining}**************")
                    header_ext.header_extract(pkt_py, hold_queue)  # heavy work
                    #packet_queue.task_done()
                    
                    #id_queue.put(header_ext.id)
                    id_var.value= header_ext.id
                    print(f"!!!!!!!!!!!!!!!this is the ID:{header_ext.id}!!!!!!!!!!")
                             
                            

                    flow_tuple, label=feature_ext_2.feature_extraction(pkt_py, header_ext.id, group_packets)
                    if not flow_tuple:
                        continue
                    prediction = "Normal" if label == 0 else "Anomaly"
                    tuple_hold_queue.put({
                        'src_ip': flow_tuple[0],
                        'dst_ip': flow_tuple[1],
                        'src_port': flow_tuple[2],
                        'dst_port': flow_tuple[3],
                        'protocol': flow_tuple[4],
                        'status': prediction
                    })
                    if prediction == "Anomaly":
                        from packet_process import prevention 
                        threading.thread(target= prevention.block_external_traffic, args= (flow_tuple, messsagebox_queue, blocked_queue,), daemon= True).start()

            except Exception as e:
                print(f"[ERROR] Packet processing failed: {e}")          
    print("!!!!!!!!!!!!!!!!!!!Exiting from the while loop!!!!!!!!!!!!!!")

def show_splash():
        splash = tk.Tk()
        splash.title("Starting Up...")
        splash.geometry("400x200")
        splash.configure(bg="#34495E")
        splash.overrideredirect(True)

        label = tk.Label(splash, text="Loading AI and Initializing...", fg="white", bg="#34495E", font=("Helvetica", 14))
        label.pack(expand=True)

        # Center the window
        splash.update_idletasks()
        x = (splash.winfo_screenwidth() // 2) - (splash.winfo_reqwidth() // 2)
        y = (splash.winfo_screenheight() // 2) - (splash.winfo_reqheight() // 2)
        splash.geometry(f"+{x}+{y}")

        # Auto-close splash screen after 15 seconds
        splash.after(15000, splash.destroy)
        splash.mainloop()
# ======Main Process==========
def main():
    import gui1
    command_queue= Queue()
    messsagebox_queue= Queue()
    blocked_queue= Queue()
    selected_interface_queue=Queue()
    selected_filter_queue= Queue()
    command_for_process= Queue()
    id_queue_lock=Lock()
    manager= Manager()
    id_var= manager.Value('i', 0)
    group_packets= manager.dict()
    exit_event= Event()  #to terminate a process
    exit_thread= threading.Event()
    interfaces= fetch_interfaces()
    p1= Process(target=packet_processing, args=(hold_queue, tuple_hold_queue, group_packets, id_var, id_queue_lock, packet_queue, exit_event, messsagebox_queue, blocked_queue))
    p2= Process(target=gui1.gui_processing, args=(command_queue, messsagebox_queue, hold_queue, 
                                             tuple_hold_queue, group_packets, interfaces, 
                                             selected_interface_queue, selected_filter_queue, id_var, blocked_queue))
    p1.start()
    show_splash()
    p2.start()
    while True:
          if not command_queue.empty():
               command= command_queue.get()
               print(f"Main: Received command -> {command}")
               if command == "START_CAPTURE":
                    if not p1.is_alive():
                        exit_event= Event()  #to terminate a process
                        exit_thread= threading.Event()
                        p1= Process(target=packet_processing, args=(hold_queue, tuple_hold_queue, group_packets, id_var, id_queue_lock, packet_queue, exit_event, messsagebox_queue, blocked_queue))
                        p1.start()
                        show_splash()
                    t=threading.Thread(target=capturing_c, args= (selected_interface_queue, selected_filter_queue, exit_thread),daemon=True)
                    t.start() 
               elif command == "EXIT":
                    if p1.is_alive():
                        exit_event.set()
                        p1.join()
                        mylib.stop_capture()
                        exit_thread.set()
                        t.join()
                        clear_queue(hold_queue)
                        clear_queue(tuple_hold_queue)
                        clear_queue(group_packets)
                        id_var.value=0

                    return
               elif command == "STOP":
                    exit_event.set()
                    p1.join()
                    mylib.stop_capture()
                    exit_thread.set()
                    t.join()
                    clear_queue(hold_queue)
               elif command == "FINISH":
                   if p1.is_alive():
                        exit_event.set()
                        p1.join()
                   try:
                        exit_thread.set()
                        t.join()
                   except:
                        pass
                   os._exit(0)

if __name__ == '__main__':
    main()