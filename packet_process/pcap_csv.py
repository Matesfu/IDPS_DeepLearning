import os
import pandas as pd
from scapy.all import Ether, wrpcap
from datetime import datetime

def save_to_csv(feature, filename="captured_packets_feature.csv"):
    """Save extracted features to a CSV file, appending new data."""
    try:
        # Check if file exists to decide whether to write header
        feature= [feature]
        feature_df= pd.DataFrame(feature)
        file_exists = os.path.isfile(filename)

        # Append the feature DataFrame to the CSV file
        feature_df.to_csv(filename, mode='a', index=False, header=not file_exists)

        print(f"Successfully saved {len(feature_df)} packets to {filename}")
        return filename
    except Exception as e:
        print(f"Error saving to CSV: {e}")
        return None
def save_to_pcap(packets):
    if(packets):
        timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        filename = f"captured_packets_{timestamp}.pcap"
        wrpcap(filename, packets)
        print(f"the captured stored in: {filename} ")
        return filename
    else:
        print("No packets collected within the time window.")
        return None