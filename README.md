<p align="center">
  <h1 align="center">🛡️ Intelligent IDPS — AI-Powered Intrusion Detection & Prevention System</h1>
  <p align="center">
    A real-time network intrusion detection and prevention system combining <strong>high-performance C packet capture</strong>, <br/>
    <strong>UNSW-NB15 flow-based feature extraction</strong>, and a <strong>Deep Neural Network (DNN)</strong> for anomaly classification — <br/>
    all wrapped in an interactive <strong>desktop GUI</strong>.
  </p>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Windows-blue?style=flat-square" />
  <img src="https://img.shields.io/badge/Language-C%20%7C%20Python-green?style=flat-square" />
  <img src="https://img.shields.io/badge/ML%20Framework-TensorFlow-orange?style=flat-square" />
  <img src="https://img.shields.io/badge/Packet%20Library-Npcap%20%7C%20Scapy-purple?style=flat-square" />
  <img src="https://img.shields.io/badge/GUI-Tkinter-lightgrey?style=flat-square" />
</p>

---

## 📑 Table of Contents

- [Overview](#-overview)
- [Key Features](#-key-features)
- [System Architecture](#-system-architecture)
- [Project Structure](#-project-structure)
- [Prerequisites](#-prerequisites)
- [Installation](#-installation)
- [Usage](#-usage)
- [How It Works](#-how-it-works)
- [Machine Learning Model](#-machine-learning-model)
- [Technologies Used](#-technologies-used)
- [License](#-license)

---

## 🔍 Overview

**Intelligent IDPS** is a desktop application that monitors live network traffic in real time, detects potential intrusions using a pre-trained Deep Neural Network (DNN), and can automatically block malicious IP addresses by injecting Windows Firewall rules.

The system bridges high-performance raw packet capture in **C** (via Npcap/libpcap) with intelligent analysis in **Python**, using multiprocessing to ensure that the GUI, capture engine, and ML pipeline run concurrently without bottlenecks.

---

## ✨ Key Features

| Feature | Description |
|---|---|
| **🔌 Live Packet Capture** | Captures raw network packets at high speed using a C shared library (`capture.dll`) built on Npcap. |
| **📊 UNSW-NB15 Feature Extraction** | Extracts **42 flow-level features** aligned with the UNSW-NB15 dataset, including timing, protocol, connection tracking, and application layer analysis. |
| **🤖 DNN-Based Anomaly Detection** | Classifies network flows as **Normal** or **Anomaly** using a pre-trained TensorFlow/Keras deep neural network. |
| **🚫 Automated Threat Prevention** | Automatically blocks malicious external IPs by creating Windows Firewall rules (`netsh advfirewall`). |
| **🖥️ Desktop GUI** | An interactive multi-page Tkinter interface for configuring captures, viewing packets, inspecting AI-grouped flows, and managing blocked traffic. |
| **💾 Export Capabilities** | Export captured packets to **PCAP** files or extracted features to **CSV** for further offline analysis. |
| **🔄 Multi-Process Architecture** | Keeps the GUI responsive by running the packet processing pipeline and capture engine in separate processes/threads. |

---

## 🏗️ System Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│                        MAIN PROCESS (main.py)                    │
│   Orchestrates all components via multiprocessing & threading    │
├──────────┬────────────────────────────┬──────────────────────────┤
│          │                            │                          │
│  ┌───────▼────────┐   ┌──────────────▼──────────────┐           │
│  │  C Capture DLL │   │    Packet Processing        │           │
│  │  (capture.dll) │   │       (Process P1)          │           │
│  │                │   │                             │           │
│  │  • Npcap/      │   │  ┌───────────────────────┐  │           │
│  │    libpcap     │──▶│  │  Header Extraction    │  │           │
│  │  • BPF Filter  │   │  │  (header_ext.py)      │  │           │
│  │  • Raw Packets │   │  └──────────┬────────────┘  │           │
│  │    via Callback│   │             │               │           │
│  └────────────────┘   │  ┌──────────▼────────────┐  │           │
│                       │  │  Flow-Based Feature   │  │           │
│                       │  │  Extraction           │  │           │
│                       │  │  (feature_ext_2.py)   │  │           │
│                       │  │  42 UNSW-NB15 features│  │           │
│                       │  └──────────┬────────────┘  │           │
│                       │             │               │           │
│                       │  ┌──────────▼────────────┐  │           │
│                       │  │  DNN Inference        │  │           │
│                       │  │  (model_test.py)      │  │           │
│                       │  │  Normal / Anomaly     │  │           │
│                       │  └──────────┬────────────┘  │           │
│                       │             │               │           │
│                       │  ┌──────────▼────────────┐  │           │
│                       │  │  Prevention System    │  │           │
│                       │  │  (prevention.py)      │  │           │
│                       │  │  Windows Firewall     │  │           │
│                       │  └───────────────────────┘  │           │
│                       └─────────────────────────────┘           │
│                                                                  │
│  ┌──────────────────────────────────────────────────┐           │
│  │             GUI (Process P2 — gui1.py)            │           │
│  │                                                    │           │
│  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────┐ │           │
│  │  │  Start   │ │ Captured │ │ AI Flow  │ │Blocked│ │           │
│  │  │  Page    │ │ Packets  │ │  Groups  │ │Traffic│ │           │
│  │  └──────────┘ └──────────┘ └──────────┘ └──────┘ │           │
│  └──────────────────────────────────────────────────┘           │
└──────────────────────────────────────────────────────────────────┘
```

---

## 📁 Project Structure

```
IDPS_DeepLearning/
│
├── main.py                  # Entry point — orchestrates processes & threads
├── main.c                   # Standalone C capture program (development use)
├── capture.c                # C shared library for packet capture via Npcap
├── capture.h                # C header with packet capture function declarations
├── capture.dll              # Pre-compiled shared library (Windows)
├── proto_headers.h          # C struct definitions for Ethernet, IP, TCP, UDP headers
├── pcap_library1.h          # C header with Npcap includes and DLL export macros
├── assemble1.h              # C header for IP fragment reassembly
│
├── gui1.py                  # Tkinter GUI — multi-page desktop interface
├── feature_ext.py           # Feature extraction (alternative single-packet approach)
├── feature_ext_2.py         # Flow-based UNSW-NB15 feature extraction (primary)
├── header_ext.py            # Packet header extraction for treeview display
├── model_test.py            # DNN model loading, preprocessing, and inference
├── proto_service_map.py     # Protocol number-to-name and port-to-service mappings
│
├── model/                   # Machine Learning model artifacts
│   ├── dnn_model.h5         # Pre-trained DNN model (TensorFlow/Keras)
│   ├── scaler.pkl           # MinMaxScaler fitted during training
│   ├── encoder.pkl          # OneHotEncoder fitted during training
│   ├── dataset_features.jpg # Reference image of dataset feature set
│   ├── train_category.py    # Model training script
│   ├── packet_flow_ext.py   # Flow extraction helper for training data
│   ├── flowmeter_ext.py     # Flow meter extraction utility
│   └── store_to_pcap.py     # Utility to store packets as PCAP files
│
├── packet_process/          # Core packet processing modules
│   ├── feature_ext_2.py     # Flow analyzer with UNSW-NB15 feature extraction
│   ├── header_ext.py        # Extracts and formats packet header details
│   ├── prevention.py        # Windows Firewall rule management (block/unblock)
│   ├── pcap_csv.py          # Export flows to PCAP or CSV files
│   └── proto_service_map.py # Protocol and service identification mappings
│
├── toRun.txt                # Build commands for compiling the C library
├── .gitignore               # Git ignore rules
└── README.md                # This file
```

---

## 📋 Prerequisites

Before running the application, ensure the following are installed:

| Requirement | Details |
|---|---|
| **Python** | Version 3.8 or higher |
| **Npcap** | [Download Npcap](https://npcap.com/#download) — required for packet capture on Windows |
| **Npcap SDK** | [Download SDK](https://npcap.com/#download) — required if compiling `capture.dll` from source |
| **GCC (MinGW)** | Required if recompiling the C shared library |
| **Administrator Privileges** | Required for the prevention system (Windows Firewall rule injection) |

### Python Dependencies

```
tensorflow
numpy
pandas
scikit-learn
scapy
joblib
Pillow
```

---

## ⚙️ Installation

### 1. Clone the Repository

```bash
git clone https://github.com/Matesfu/IDPS_DeepLearning.git
cd IDPS_DeepLearning
```

### 2. Set Up Python Environment

```bash
python -m venv .venv
.venv\Scripts\activate       # On Windows
pip install tensorflow numpy pandas scikit-learn scapy joblib Pillow
```

### 3. Install Npcap

Download and install [Npcap](https://npcap.com/#download) with the **"Install Npcap in WinPcap API-compatible Mode"** option checked.

### 4. Compile the C Shared Library *(optional — pre-compiled DLL is included)*

If you need to recompile `capture.dll`:

```bash
gcc -shared -o capture.dll capture.c -I"C:\Program Files\Npcap-SDK\Include" -L"C:\Program Files\Npcap-SDK\Lib\x64" -lpacket -lwpcap -lws2_32
```

> **Note**: Adjust the SDK paths if your Npcap SDK is installed in a different location.

---

## 🚀 Usage

### Running the Application

```bash
# For full prevention capabilities, run as Administrator
python main.py
```

### Step-by-Step Workflow

1. **Launch** — The application starts with a splash screen while the AI model loads.
2. **Select Network Interface** — Choose the active network adapter from the dropdown menu on the start page.
3. **Set Filter** *(optional)* — Enter a [BPF filter expression](https://www.tcpdump.org/manpages/pcap-filter.7.html) (e.g., `tcp`, `port 80`, `host 192.168.1.1`) to narrow captured traffic.
4. **Capture** — Click the **Capture** button to start live packet monitoring.
5. **Monitor** — View captured packets in real time on the **General** tab:
   - Click any packet row to see detailed header information (MAC, IP, TCP/UDP fields).
6. **AI Detection** — Switch to the **AI Grouped Traffic** tab to see flow-level analysis:
   - Flows are grouped by 5-tuple (Src IP, Dst IP, Src Port, Dst Port, Protocol).
   - Each flow is labeled as **Normal** or **Anomaly** by the DNN model.
   - Click a flow to inspect its extracted features and individual packets.
7. **Prevention** — Anomalous flows are automatically blocked. View and manage blocked IPs on the **Blocked Traffic** tab.
8. **Export** — Save selected flows as PCAP files or export extracted features to CSV.

---

## ⚙️ How It Works

### 1. Packet Capture (C Layer)

The `capture.dll` shared library interfaces directly with Npcap to capture raw Ethernet frames. It provides functions to:
- **List available network interfaces** (`list_interfaces`)
- **Start capture** with a BPF filter and a Python callback (`start_pkt_capture`)
- **Stop capture** gracefully (`stop_capture`)

Raw packet bytes are passed to Python via a **ctypes callback function**, enabling cross-language, high-performance packet delivery.

### 2. Header Extraction

Each captured packet is parsed using **Scapy** to extract:
- Ethernet headers (MAC addresses, EtherType)
- IP headers (source/destination IP, TTL, protocol, flags)
- TCP/UDP headers (ports, flags, sequence numbers, window size)

This data is displayed in the GUI's packet treeview in real time.

### 3. Flow-Based Feature Extraction

Packets are aggregated into **network flows** based on their 5-tuple. For each completed flow (determined by a configurable timeout), **42 features** aligned with the [UNSW-NB15 dataset](https://research.unsw.edu.au/projects/unsw-nb15-dataset) are extracted:

| Category | Features |
|---|---|
| **Timing** | `dur`, `rate`, `sinpkt`, `dinpkt`, `sjit`, `djit` |
| **Volume** | `spkts`, `dpkts`, `sbytes`, `dbytes`, `sload`, `dload`, `smean`, `dmean` |
| **TCP** | `swin`, `dwin`, `stcpb`, `dtcpb`, `tcprtt`, `synack`, `ackdat`, `sttl`, `dttl` |
| **Loss** | `sloss`, `dloss` |
| **Connection Tracking** | `ct_srv_src`, `ct_srv_dst`, `ct_state_ttl`, `ct_dst_ltm`, `ct_src_dport_ltm`, `ct_dst_sport_ltm`, `ct_dst_src_ltm`, `ct_src_ltm` |
| **Application Layer** | `trans_depth`, `response_body_len`, `is_ftp_login`, `ct_ftp_cmd`, `ct_flw_http_mthd` |
| **Protocol/Service** | `proto`, `service`, `state` |
| **Identity** | `is_sm_ips_ports` |

### 4. DNN Inference

Extracted features are preprocessed (MinMax scaling for numerical features, One-Hot encoding for categorical features) and fed into a **pre-trained Deep Neural Network** (`dnn_model.h5`). The model outputs a binary prediction:
- **0** → Normal traffic
- **1** → Anomalous / Potentially malicious traffic

### 5. Prevention System

When an anomaly is detected, the system identifies the external (non-private) IP address and automatically creates **Windows Firewall rules** using `netsh advfirewall` to block both inbound and outbound traffic from/to that IP. Blocked IPs can be unblocked through the GUI at any time.

---

## 🧠 Machine Learning Model

| Property | Detail |
|---|---|
| **Architecture** | Deep Neural Network (DNN) |
| **Framework** | TensorFlow / Keras |
| **Training Dataset** | [UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset) |
| **Task** | Binary classification (Normal vs. Anomaly) |
| **Preprocessing** | MinMaxScaler (numerical) + OneHotEncoder (categorical) |
| **Model File** | `model/dnn_model.h5` |
| **Scaler** | `model/scaler.pkl` |
| **Encoder** | `model/encoder.pkl` |

---

## 🛠️ Technologies Used

| Layer | Technology |
|---|---|
| **Packet Capture** | C, Npcap (libpcap), ctypes (Python ↔ C bridge) |
| **Packet Parsing** | Scapy |
| **Feature Extraction** | Python (NumPy, Pandas) |
| **Machine Learning** | TensorFlow, Keras, scikit-learn |
| **GUI** | Tkinter, Pillow |
| **Prevention** | Windows Firewall (netsh advfirewall) |
| **Concurrency** | Python multiprocessing, threading |

---

## 📄 License

This project is developed as a **Final Year Project**.

---


