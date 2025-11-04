import tkinter as tk
from tkinter import ttk
from PIL import Image, ImageTk
from tkinter import messagebox
import time
import threading
import threading
import re
from multiprocessing import Process, Queue, queues
from packet_process import pcap_csv, prevention
blocked=[]



packet_details_store = {}
def gui_processing(command_queue, messsagebox_queue, hold_queue, tuple_hold_queue, group_packets, interfaces, selected_interface_queue, selected_filter_queue, id_var, blocked_queue):
    global blocked
    import tkinter as tk
    class MainApplication:
        def __init__(self, root):
            self.root= root
            self.root.title("Intelligent IDPS")
            self.root.configure(bg="#2C3E50")
            self.root.geometry("1000x700")
            self.root.protocol("WM_DELETE_WINDOW", self.on_close)

            # 🟦 Main frame to hold nav + pages
            self.main_frame = tk.Frame(self.root, bg="#2C3E50")
            self.main_frame.pack(fill="both", expand=True)
            # 🟦 Navigation Bar Frame (global)
            self.nav_bar = tk.Frame(self.main_frame, bg="#1ABC9C", height= 50)
            self.nav_bar.pack(side="top", fill="x")
            self.nav_bar.pack_propagate(False)  # prevent shrinking

            self.general_btn = tk.Button(self.nav_bar, text="General", command=lambda: self.show_frame("Page1"),
                                        bg="#16A085", fg="white", font=('Segoe UI', 11, 'bold'), relief="flat", padx=10, pady=5)
            self.general_btn.pack(side="left", padx=10, pady=5)
            

            self.detail_btn = tk.Button(self.nav_bar, text="AI Grouped traffic", command=lambda: self.show_frame("DetailPage"),
                                        bg="#2980B9", fg="white", font=('Segoe UI', 11, 'bold'), relief="flat", padx=10, pady=5)
            self.detail_btn.pack(side="left", padx=10, pady=5)
            self.detection_btn= tk.Button(self.nav_bar, text="Blocked Traffic", command=lambda: self.show_frame("BlockedPage"),
                                        bg= "#9B59B6", fg="white", font=('Segoe UI', 11, 'bold'), relief="flat", padx=10, pady=5)
            self.detection_btn.pack(side="left", padx=10, pady=5)

            # Main Container for pages
            self.container = tk.Frame(root)
            self.container.pack(fill="both", expand=True)
            self.container.grid_rowconfigure(0, weight=1)
            self.container.grid_columnconfigure(0, weight=1)
            self.frames = {}  # Dictionary to store different pages

            # Add all pages to the frames dictionary
            for F in (MyApp, Page1, DetailPage, BlockedPage):
                page_name = F.__name__
                frame = F(parent=self.container, controller=self)
                self.frames[page_name] = frame
                frame.grid(row=0, column=0, sticky="nsew")

            self.show_frame("MyApp")  # Show home page by default

        def show_frame(self, page_name):
            """Show a frame for the given page name."""
            frame = self.frames[page_name]
            frame.tkraise()  # Bring the frame to the top

            if page_name== "MyApp":
                self.nav_bar.pack_forget()

                self.frames["DetailPage"].clear_data()
                self.frames["BlockedPage"].clear_data()
            else:
                self.nav_bar.pack(side="top", fill="x")
        
        def on_close(self):
            self.unblock_traffics()
            if messagebox.askyesno("Exit", "Are you sure you want to exit?"):
                command_queue.put("FINISH")
                self.root.destroy()

        def unblock_traffics(self):
            def unblock():
                if (blocked):
                    success_ips=[]
                    for ip in blocked:
                        if prevention.remove_block(ip):
                            success_ips.aapend(ip)
                    blocked.clear()
                    self.tree.after(0, lambda: messagebox.showinfo("Unblocked", f"Unblocked {len(success_ips)} IPs."))
                    self.tree.after(0, lambda: self.frames["BlockedPage"].clear_data())
            if blocked and messagebox.askyesno("Caution", "There are blocked traffics. Do you want to unblock them?"):
                threading.Thread(target=unblock, daemon=True).start()

    class Page1(tk.Frame):
        def __init__(self, parent, controller):
            super().__init__(parent, bg="#34495E")
            self.controller = controller
            self.configure(bg="#34495E")

            self.grid_rowconfigure(1, weight=1)
            self.grid_columnconfigure(0, weight=1)

            self.show_widget()
            self.tree_thread()

        def tree_thread(self):
            threading.Thread(target=self.update_treeview, daemon=True).start()

        def show_widget(self):
            tk.Label(self, text="Captured Packets:", font=("Segoe UI", 13, 'bold'),
                    bg="#34495E", fg="white").grid(row=0, column=0, padx=15, pady=5, sticky="w")

            # Treeview setup
            self.tree_view = ttk.Treeview(
                self,
                columns=("No.", "Time", "Source IP", "Destination IP", "Protocol", "Source Port", "Destination Port"),
                show="headings", height=12  # Reduce height to make room
            )
            self.tree_view.heading("No.", text="No.")
            self.tree_view.heading("Time", text="Time")
            self.tree_view.heading("Source IP", text="Source IP")
            self.tree_view.heading("Destination IP", text="Destination IP")
            self.tree_view.heading("Protocol", text="Protocol")
            self.tree_view.heading("Source Port", text="Source Port")
            self.tree_view.heading("Destination Port", text="Destination Port")

            self.tree_view.column("No.", width=50)
            self.tree_view.column("Time", width=100)
            self.tree_view.column("Source IP", width=150)
            self.tree_view.column("Destination IP", width=150)
            self.tree_view.column("Protocol", width=100)
            self.tree_view.column("Source Port", width=100)
            self.tree_view.column("Destination Port", width=100)

            self.tree_view.grid(row=1, column=0, sticky='nsew', padx=20, pady=(10, 5))
            
            # Add scrollbar
            self.tree_scroll = tk.Scrollbar(self, orient="vertical", command=self.tree_view.yview)
            self.tree_scroll.grid(row=1, column=1, sticky="ns", pady=(10, 5))
            self.tree_view.configure(yscrollcommand=self.tree_scroll.set)

            self.tree_view.bind("<ButtonRelease-1>", self.display_packet_details)

            # Add the detailed text box BELOW the treeview
            self.text_frame = tk.Frame(self, bg="#34495E")
            self.text_frame.grid(row=2, column=0, sticky="w", padx=20, pady=(5, 10)) 

            self.detailed_text = tk.Text(self.text_frame, height=8, width= 60, wrap="word", bg="white", fg="black", font=("Segoe UI", 10))
            self.detailed_text.grid(row=0, column=0, sticky="nsew")
            self.detail_scroll= tk.Scrollbar(self.text_frame, orient= "vertical", command= self.detailed_text.yview)
            self.detail_scroll.grid(row=0, column=1, sticky="ns")
            self.detailed_text.config(yscrollcommand=self.detail_scroll.set)
            # Button frame
            self.button_frame = tk.Frame(self, bg="#34495E")
            self.button_frame.grid(row=3, column=0, pady=10, sticky="ew", padx=20)
            stop_button = tk.Button(
                self.button_frame, text="⏹ Stop", command=self.stop_capture,
                bg="#E67E22", fg="white", font=('Segoe UI', 12, 'bold')
            )
            stop_button.grid(row=0, column=2, padx=5)
            tk.Button(
                self.button_frame, text="Captured Number", command=self.captured_num,
                bg="#3498DB", fg="white", font=('Segoe UI', 12)
            ).grid(row=0, column=0, padx=5)
            tk.Button(
                self.button_frame, text="Back to Start",
                command=lambda: (self.controller.show_frame("MyApp"), self.clear_info(), self.controller.unblock_traffics()),
                bg="#E74C3C", fg="white", font=('Segoe UI', 12)
            ).grid(row=0, column=1, padx=5)

        def clear_info(self):
            #stop capturing
            command_queue.put("STOP")
            self.tree_view.delete(*self.tree_view.get_children())
            self.detailed_text.delete(1.0, tk.END)

        def stop_capture(self):
            command_queue.put("STOP")
            packet_num = id_var.value
            messagebox.showinfo("Capture Status", f"Packet capture stopped, {packet_num} number of packets captured!")

        def captured_num(self):
            packet_num = id_var.value
            messagebox.showinfo("Capture Status", f"{packet_num} number of packets captured")

        def update_treeview(self):
            """while True:
                try:
                    batch=[]
                    while len(batch)<50:
                        temp= hold_queue.get(timeout=0.1)
                        packet_counter= temp["No"]
                        packet_details_store[packet_counter]= temp["detail"]
                        batch.append(temp)
                    if batch:
                        self.tree_view.after(0,self.insert_tree_rows, batch)
                except queues.Empty:
                    continue"""
            while True:
                try:
                    temp= hold_queue.get(timeout= 0.1)
                    packet_counter= temp["No"]
                    packet_details_store[packet_counter]= temp["detail"]
                    if temp:
                        self.tree_view.after(0,self.insert_tree_rows, temp) 
                except queues.Empty:
                    continue


        def insert_tree_rows(self, temp):
                #for temp in batch:
                    self.tree_view.insert("", "end", text="", values=(
                        temp.get("No", "N/A"), temp.get("time"),
                        temp.get("src_ip", "N/A"), temp.get("dst_ip", "N/A"),
                        temp.get("ip_protocol", "N/A"), temp.get("sport", "N/A"),
                        temp.get("dport", "N/A")
                    ))

        def display_packet_details(self, event):
            selected_item = self.tree_view.selection()
            if selected_item:
                values = self.tree_view.item(selected_item[0], "values")
                order_number = int(values[0])
                packet_info = packet_details_store.get(order_number, "No details available.")
                self.detailed_text.delete(1.0, tk.END)
                self.detailed_text.insert(tk.END, packet_info)


    class MyApp(tk.Frame):
        def __init__(self, parent, controller):
            super().__init__(parent, bg="#34495E", padx=30, pady=30)
            self.controller=controller
            
            self.create_widget()
            #start the packet worker, initiate only once when the program starts
            #threading.Thread(target=self.packet_worker, daemon=True).start()
            
        def create_widget(self):
            self.label1= tk.Label(self, text="Network Interface:", font=('Segoe UI', 12, 'bold'), bg="#34495E", fg="white")
            self.label1.grid(row=0, column=0, padx=15, pady=5, sticky='e')
            #list menu
            self.int_var = tk.StringVar()
            self.int_var.set("Select network Interface")
            self.interface = self.fetch_interfaces()

            # Ensure you have a list of interfaces, not a single long string
            if self.interface:
                self.nic_menu = tk.OptionMenu(self, self.int_var, *self.interface)  # Unpack the list correctly
                self.nic_menu.config(width=20, font=('Segoe UI', 12), bg="#1ABC9C", fg="white")
                self.nic_menu.grid(row=0, column=1, padx=10, pady=5, sticky='w')
            #list menu end
            
            self.label2= tk.Label(self, text='Filter:', font=('Segoe UI', 12, 'bold'), bg="#34495E", fg="white")
            self.label2.grid(row=1, column=0, padx=15, pady=5, sticky='e')
            self.label2_entry= tk.Entry(self, font=('Segoe UI', 12), bg="#E74C3C", fg="white")
            self.label2_entry.grid(row=1, column=1, padx=10, pady=5, sticky='w')
            self.button_submit= tk.Button(self, text='capture', command= self.thread_capture, bg="#1ABC9C", fg="white", font=('Segoe UI', 12, 'bold'))
            self.button_submit.grid(row=2, column=2, columnspan=2, pady=20)

        def thread_capture(self):
            threading.Thread(target= self.on_click, daemon=True).start()
            self.controller.show_frame("Page1")
        def on_click(self):
            device_name= self.int_var.get()
            filter_exp= self.label2_entry.get().encode("utf-8")
            if (device_name=="Select network Interface"):
                messagebox.showerror("Missing Information", "please, give network interface")
            selected_filter_queue.put(filter_exp)
            selected_interface_queue.put(device_name)
            command_queue.put("START_CAPTURE")
        def fetch_interfaces(self):
            return interfaces
            

    class DetailPage(tk.Frame):
        def __init__(self, parent, controller):
            super().__init__(parent, bg="#34495E")
            self.controller = controller
            self.selected_flow = None

            self.feature_columns = ('dur', 'proto', 'service', 'state', 'spkts', 'dpkts', 'sbytes', 'dbytes', 'rate', 'sttl',
        'dttl', 'sload', 'dload', 'sloss', 'dloss', 'sinpkt', 'dinpkt', 'sjit',
        'djit', 'swin', 'stcpb', 'dtcpb', 'dwin', 'tcprtt', 'synack', 'ackdat',
        'smean', 'dmean', 'trans_depth', 'response_body_len', 'ct_srv_src',
        'ct_state_ttl', 'ct_dst_ltm', 'ct_src_dport_ltm', 'ct_dst_sport_ltm',
        'ct_dst_src_ltm', 'is_ftp_login', 'ct_ftp_cmd', 'ct_flw_http_mthd',
        'ct_src_ltm', 'ct_srv_dst', 'is_sm_ips_ports')
            # Main title
            tk.Label(self, text="Flow Details", font=("Segoe UI", 16, 'bold'),
                    bg="#34495E", fg="white").pack(pady=10)

            # 🟦 Main Treeview for flows
            self.create_main_tree()

            # Container for the additional trees
            self.detail_container = tk.Frame(self, bg="#34495E")
            self.detail_container.pack(fill="both", expand=True, padx=20, pady=10)

            # 🟢 Set up the detail trees at startup
            self.setup_detail_trees()

            # Button area at the bottom
            self.button_container = tk.Frame(self, bg="#34495E")
            self.button_container.pack(fill="x", padx=20, pady=10)

            # # Example: add buttons from MainApplication
            # btn1 = tk.Button(self.button_container, text="Refresh", bg="#1ABC9C", fg="white")
            # btn2 = tk.Button(self.button_container, text="Export", bg="#E67E22", fg="white")
            # btn1.pack(side="left", padx=10)
            # btn2.pack(side="left", padx=10)

            # Thread control
            self.click_thread = None
            self.click_event = None

            # 🟦 Start update loop in a background thread
            self.running = True
            self.selected_row_values = None
            threading.Thread(target=self.update_tree_loop, daemon=True).start()

        def create_main_tree(self):
            """Create the main flow treeview"""
            columns = ("Src IP", "Dst IP", "Src Port", "Dst Port", "Protocol", "Status")
            tree_frame= tk.Frame(self)
            tree_frame.pack(fill= "x", padx=20, pady= 10)
            self.tree = ttk.Treeview(tree_frame, columns=columns, show="headings", height=10)
            for col in columns:
                self.tree.heading(col, text=col)
                self.tree.column(col, width=120)

            self.tree.pack(fill="both", side="left", expand=True)
            self.scrollbar = tk.Scrollbar(tree_frame, orient="vertical", command=self.tree.yview)
            self.tree.configure(yscrollcommand=self.scrollbar.set)
            self.scrollbar.pack(side="right", fill="y")
            self.tree.bind("<ButtonRelease-1>", self.handle_tree_click)

        def setup_detail_trees(self):
            """Create the feature and packet trees with labels"""

            # ==== 🟢 Feature Info ====
            tk.Label(self.detail_container, text="Feature Information",
                    bg="#34495E", fg="white", font=("Segoe UI", 14, 'bold')).pack(anchor="w", padx=10)

            feature_frame = tk.Frame(self.detail_container, bg="#34495E")
            feature_frame.pack(fill="x", padx=10, pady=5)

            self.feature_tree = ttk.Treeview(feature_frame, columns=self.feature_columns, show="headings", height=1)
            for col in self.feature_columns:
                self.feature_tree.heading(col, text=col)
                self.feature_tree.column(col, width=200)
            self.feature_tree.pack(fill="x", padx=5, pady=5)

            feature_scroll = tk.Scrollbar(feature_frame, orient="horizontal", command=self.feature_tree.xview)
            self.feature_tree.configure(xscrollcommand=feature_scroll.set)
            feature_scroll.pack(fill="x")

            # ==== 🟢 Packet Info ====
            tk.Label(self.detail_container, text="Packet Information",
                    bg="#34495E", fg="white", font=("Segoe UI", 14, 'bold')).pack(anchor="w", padx=10)

            packet_frame = tk.Frame(self.detail_container, bg="#34495E")
            packet_frame.pack(fill="both", expand=True, padx=10, pady=5)

            packet_columns = ("id", "Src IP", "Dst IP", "Protocol", "Src Port", "Dst Port")
            self.packet_tree = ttk.Treeview(packet_frame, columns=packet_columns, show="headings", height=5)
            for col in packet_columns:
                self.packet_tree.heading(col, text=col)
                self.packet_tree.column(col, width=60)
            self.packet_tree.pack(fill="both", side="left", expand=True)

            y_scroll = tk.Scrollbar(packet_frame, orient="vertical", command=self.packet_tree.yview)
            self.packet_tree.configure(yscrollcommand=y_scroll.set)
            y_scroll.pack(side="right", fill="y")

            # Set initial placeholder rows
            self.feature_tree.insert("", "end", values=("No features available", "", ""))
            self.packet_tree.insert("", "end", values=("No packets available", "", "", "", "", "", "", ""))
            # Bottom button frame
            self.button_frame = tk.Frame(self, bg="#34495E")
            self.button_frame.pack(pady=10)

            self.save_pcap_btn = tk.Button(self.button_frame, text="Save to PCAP", command=self.save_to_pcap, state="disabled")
            self.save_csv_btn = tk.Button(self.button_frame, text="Save to CSV", command=self.save_to_csv, state="disabled")
            self.unblock_btn = tk.Button(self.button_frame, text="block", command=self.block_selected, state="disabled")

            self.save_pcap_btn.pack(side="left", padx=10)
            self.save_csv_btn.pack(side="left", padx=10)
            self.unblock_btn.pack(side="left", padx=10)
            
        def clear_data(self):
            if hasattr(self, "tree"):
                for item in self.tree.get_children():
                    self.tree.delete(item)
            if hasattr(self, "feature_tree"):
                for item in self.feature_tree.get_children():
                    self.feature_tree.delete(item)
                self.feature_tree.insert("", "end", values=("No features available", "", ""))
            if hasattr(self, "packet_tree"):
                for item in self.packet_tree.get_children():
                    self.packet_tree.delete(item)
                self.packet_tree.insert("", "end", values=("No packets available", "", "", "", "", "", "", ""))

        def update_tree_loop(self):
            """Continuously checks for new flows and updates the treeview."""
            while self.running:
                try:
                    temp = tuple_hold_queue.get(timeout= 0.1)
                    self.tree.after(0, self.update_tree_row, temp)
                except queues.Empty:
                    continue
        def update_tree_row(self, temp):
            self.tree.insert("", "end", values=(
                        temp["src_ip"], temp["dst_ip"],
                        temp["src_port"], temp["dst_port"],
                        temp["protocol"], temp["status"]
                    ))


        def handle_tree_click(self, event):
            """Handle tree click event with thread safety"""
            if self.click_thread and self.click_thread.is_alive():
                self.click_event.set()
                self.click_thread.join()

            self.click_event = threading.Event()
            item= self.tree.identify_row(event.y)# Read UI in the main thread
            self.click_thread = threading.Thread(
                target=self.process_click_in_thread,
                args=(item,),
                daemon=True
            )
            self.click_thread.start()

        def process_click_in_thread(self, item):
            """Process click in background thread"""
            if self.click_event.is_set() or not item:
                return
            
            values= self.tree.item(item, "values")
            if not values:
                return
            
            selected_flow = (
                values[0],  # src_ip
                values[1],  # dst_ip
                int(values[2]),  # src_port as int
                int(values[3]),  # dst_port as int # dst_port
                values[4]   # protocol
            )
            self.selected_row_values = selected_flow

            # 🟡 Step 1: Extract raw_features and packets (background thread)
            flow_data = group_packets.get(selected_flow, {})
            raw_features = flow_data.get("raw_features", {})
            packet_ids = flow_data.get("id", [])
            packets = []
            for id in packet_ids:
                temp = packet_details_store.get(id, "")
                source_ip = re.search(r'Source IP:\s*(\S+)', temp)
                destination_ip = re.search(r'Destination IP:\s*(\S+)', temp)
                protocol = re.search(r'Header:\s*(\S+)', temp)
                source_port = re.search(r'Source Port:\s*(\d+)', temp)
                destination_port = re.search(r'Destination Port:\s*(\d+)', temp)

                if source_ip and destination_ip and protocol and source_port and destination_port:
                    packets.append((
                        id,
                        source_ip.group(1),
                        destination_ip.group(1),
                        protocol.group(1),
                        source_port.group(1),
                        destination_port.group(1)
                    ))

            self.after(0, lambda: self.on_tree_click(selected_flow, raw_features, packets))

 

        def on_tree_click(self, selected_flow, raw_features, packets):
            """Update the feature and packet trees based on the selected flow"""

            # Clear old data
            for i in self.feature_tree.get_children():
                self.feature_tree.delete(i)
            for i in self.packet_tree.get_children():
                self.packet_tree.delete(i)

             # 🔵 Insert features
            if not raw_features:
                self.feature_tree.insert("", "end", values=("No features available", "", ""))
            else:
                ordered_values = tuple(
                    raw_features.get(col, "") for col in self.feature_columns
                )
                self.feature_tree.insert("", "end", values=ordered_values)

            # 🔵 Insert packets
            for packet in packets:
                self.packet_tree.insert("", "end", values=packet)

            # Enable buttons when a row is selected
            self.save_pcap_btn.config(state="normal")
            self.save_csv_btn.config(state="normal")
            self.unblock_btn.config(state="normal")

        def save_to_pcap(self):
            if self.selected_row_values:
                print(f"[SAVE TO PCAP] {self.selected_row_values}")
                selected_flow= (self.selected_row_values[0], self.selected_row_values[1],
                                self.selected_row_values[2], self.selected_row_values[3],
                                self.selected_row_values[4])
                flow_data = group_packets.get(selected_flow, {})
                raw_packets = flow_data.get("packets", {})
                def thread_function():
                    try:
                        filename= pcap_csv.save_to_pcap(raw_packets)
                        if filename:
                            self.tree.after(0, lambda: messagebox.showinfo("Pcap store Status", f"successfully saved in {filename}"))
                        else:
                            self.tree.after(0, lambda: messagebox.showerror("Error", "Error while saving to pcap"))
                    except Exception as e:
                        self.tree.after(0, lambda: messagebox.showerror("Exception", f"An error occurred: {e}"))

                threading.Thread(target= thread_function, daemon=True).start()
        def save_to_csv(self):
            if self.selected_row_values:
                print(f"[SAVE TO CSV] {self.selected_row_values}")
                selected_flow= (self.selected_row_values[0], self.selected_row_values[1],
                                self.selected_row_values[2], self.selected_row_values[3],
                                self.selected_row_values[4])
                flow_data= group_packets.get(selected_flow, {})
                raw_features= flow_data.get('raw_features', {})
                def thread_function():
                    try:
                        filename= pcap_csv.save_to_csv(raw_features)
                        if filename:
                            self.tree.after(0, lambda: messagebox.showinfo("CSV store Status", f"Successfully appended in {filename}"))
                        else:
                            self.tree.after(0, lambda: messagebox.showerror("Error", "Error while appending to CSV"))
                    except Exception as e:
                        self.tree.after(0, lambda: messagebox.showerror("Exception", f"An error occurred: {e}"))

                threading.Thread(target=thread_function, daemon=True).start()
        def block_selected(self):
            if self.selected_row_values:
                src_ip, dst_ip = self.selected_row_values[0],  self.selected_row_values[1] 
                #print(f"[UNBLOCK IP] {ip_to_unblock}")
                ip_to_block= None
                if not prevention.is_private(src_ip):
                    ip_to_block= src_ip
                elif not prevention.is_private(dst_ip):
                    ip_to_block= dst_ip
                if ip_to_block:
                    if ip_to_block in blocked:
                        messagebox.showinfo("Reminder", f"{ip_to_block} is already blocked")  
                    else:
                        def thread_function():
                            bool_val= prevention.prev_system(ip_to_block)
                            if(bool_val):
                                blocked.append(ip_to_block)
                                blocked_queue.put({"src_ip": self.selected_row_values[0], "dst_ip": self.selected_row_values[1],
                                                   "src_port": self.selected_row_values[2], "dst_port": self.selected_row_values[3], "protocol": self.selected_row_values[4]})
                                self.tree.after(0, lambda: messagebox.showinfo("Block Status", f"{ip_to_block} has successfully blocked"))
                            else:
                                self.tree.after(0, lambda: messagebox.showerror("Error", f"Error while blocking {ip_to_block}, App is not Running in Adminstrator"))

                        threading.Thread(target= thread_function, daemon=True).start()
                else:
                    messagebox.showerror("Error", "No IP to Block")

    class BlockedPage(tk.Frame):
        def __init__(self, parent, controller):
            super().__init__(parent, bg="#34495E")
            self.controller = controller

            self.tree_frame = tk.Frame(self)
            self.tree_frame.pack(fill="x", padx=20, pady=10)

            self.tree = ttk.Treeview(self.tree_frame, columns=(
                "src_ip", "dst_ip", "src_port", "dst_port", "protocol"), show="headings")

            headings = {
                "src_ip": "Source IP",
                "dst_ip": "Destination IP",
                "src_port": "Source Port",
                "dst_port": "Destination Port",
                "protocol": "Protocol"
            }

            for col, text in headings.items():
                self.tree.heading(col, text=text)
                self.tree.column(col, width=120, anchor="center")

            self.tree.pack(fill="both", side="left", expand=True)
            self.scrollbar = tk.Scrollbar(self.tree_frame, orient="vertical", command=self.tree.yview)
            self.tree.configure(yscrollcommand=self.scrollbar.set)
            self.scrollbar.pack(side="right", fill="y")

            self.selected_row_values = None
            self.row_id= None


            # Bottom button frame
            self.button_frame = tk.Frame(self, bg="#34495E")
            self.button_frame.pack(pady=10)

            self.save_pcap_btn = tk.Button(self.button_frame, text="Save to PCAP", command=self.save_to_pcap, state="disabled")
            self.save_csv_btn = tk.Button(self.button_frame, text="Save to CSV", command=self.save_to_csv, state="disabled")
            self.unblock_btn = tk.Button(self.button_frame, text="Unblock", command=self.unblock_ip, state="disabled")

            self.save_pcap_btn.pack(side="left", padx=10)
            self.save_csv_btn.pack(side="left", padx=10)
            self.unblock_btn.pack(side="left", padx=10)

            # Start update thread
            self.running = True
            threading.Thread(target=self.update_tree_loop, daemon=True).start()

            self.tree.bind("<Button-1>", self.on_tree_click)


        def update_tree_loop(self):
            while self.running:
                try:
                    temp = blocked_queue.get(timeout=0.1)
                    self.tree.after(0, self.update_tree_row, temp)
                except queues.Empty:
                    continue

        def update_tree_row(self, temp):
            self.insert_row(temp["src_ip"], temp["dst_ip"], temp["src_port"], temp["dst_port"], temp["protocol"])

        def insert_row(self, src_ip, dst_ip, src_port, dst_port, protocol):
            self.tree.insert("", "end", values=(src_ip, dst_ip, src_port, dst_port, protocol))

        def on_tree_click(self, event):
            self.row_id = self.tree.identify_row(event.y)
            if not self.row_id:
                return

            self.selected_row_values = self.tree.item(self.row_id)["values"]

            # Enable buttons when a row is selected
            self.save_pcap_btn.config(state="normal")
            self.save_csv_btn.config(state="normal")
            self.unblock_btn.config(state="normal")

        def save_to_pcap(self):
            if self.selected_row_values:
                print(f"[SAVE TO PCAP] {self.selected_row_values}")
                selected_flow= (self.selected_row_values[0], self.selected_row_values[1],
                                self.selected_row_values[2], self.selected_row_values[3],
                                self.selected_row_values[4])
                flow_data = group_packets.get(selected_flow, {})
                raw_packets = flow_data.get("packets", {})
                def thread_function():
                    try:
                        filename= pcap_csv.save_to_pcap(raw_packets)
                        if filename:
                            self.tree.after(0, lambda: messagebox.showinfo("Pcap store Status", f"successfully saved in {filename}"))
                        else:
                            self.tree.after(0, lambda: messagebox.showerror("Error", "Error while saving to pcap"))
                    except Exception as e:
                        self.tree.after(0, lambda: messagebox.showerror("Exception", f"An error occurred: {e}"))

                threading.Thread(target= thread_function, daemon=True).start()

        def save_to_csv(self):
            if self.selected_row_values:
                print(f"[SAVE TO CSV] {self.selected_row_values}")
                selected_flow= (self.selected_row_values[0], self.selected_row_values[1],
                                self.selected_row_values[2], self.selected_row_values[3],
                                self.selected_row_values[4])
                flow_data= group_packets.get(selected_flow, {})
                raw_features= flow_data.get('raw_features', {})
                def thread_function():
                    try:
                        filename= pcap_csv.save_to_csv(raw_features)
                        if filename:
                            self.tree.after(0, lambda: messagebox.showinfo("CSV store Status", f"Successfully appended in {filename}"))
                        else:
                            self.tree.after(0, lambda: messagebox.showerror("Error", "Error while appending to CSV"))
                    except Exception as e:
                        self.tree.after(0, lambda: messagebox.showerror("Exception", f"An error occurred: {e}"))

                threading.Thread(target=thread_function, daemon=True).start()

        def unblock_ip(self):
            if self.selected_row_values:
                src_ip, dst_ip = self.selected_row_values[0],  self.selected_row_values[1] 
                #print(f"[UNBLOCK IP] {ip_to_unblock}")
                ip_to_unblock= None
                if not prevention.is_private(src_ip):
                    ip_to_unblock= src_ip
                elif not prevention.is_private(dst_ip):
                    ip_to_unblock= dst_ip

                def unblock_task():
                    success= prevention.remove_block(ip_to_unblock)
                    self.tree.after(0, lambda: self.post_unblock(ip_to_unblock, success))

                threading.Thread(target= unblock_task, daemon= True).start()

        def post_unblock(self, ip_to_unblock, success):
            if success:
               messagebox.showinfo("Unblocking", f"Successfully unblocked {ip_to_unblock}")
               if hasattr(self, "row_id"):
                  self.tree.delete(self.row_id)
                  self.row_id = None
                  self.selected_row_values = None
                  blocked.remove(ip_to_unblock) 
            else:
                messagebox.showerror("Error", f"Error while unblocking {ip_to_unblock}")

        def clear_data(self):
            if hasattr(self, "tree"):
                for item in self.tree.get_children():
                    self.tree.delete(item)

    root_window= tk.Tk()
    app= MainApplication(root_window)
    root_window.mainloop() 
        
