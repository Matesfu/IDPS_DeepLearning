import subprocess
import shutil
import os
import time

def run_cicflowmeter_with_bat(pcap_file_path, cicflowmeter_dir):
    """
    Runs CICFlowMeter using its .bat file on Windows.

    Args:
        pcap_file_path (str): The full path to your input .pcap file.
        cicflowmeter_dir (str): Path to the CICFlowMeter folder that contains the .bat file.

    Returns:
        str: Path to the extracted CSV file, or None if something went wrong.
    """
    input_dir = os.path.join(cicflowmeter_dir, "input")
    output_dir = os.path.join(cicflowmeter_dir, "output")
    bat_file = os.path.join(cicflowmeter_dir, "CICFlowMeter.bat")

    # Ensure the input/output folders exist
    os.makedirs(input_dir, exist_ok=True)
    os.makedirs(output_dir, exist_ok=True)

    # Copy the pcap file to CICFlowMeter input folder
    try:
        shutil.copy(pcap_file_path, input_dir)
        print(f"[+] Copied {pcap_file_path} to {input_dir}")
    except Exception as e:
        print(f"[!] Failed to copy PCAP file: {e}")
        return None

    try:
        print(f"[+] Running CICFlowMeter...")
        subprocess.run(["cmd", "/c", bat_file], cwd=cicflowmeter_dir, check=True)

        # Wait for CSV to appear in output
        print(f"[+] Waiting for output CSV...")
        time.sleep(5)  # optional delay to let the output generate

        csv_files = [f for f in os.listdir(output_dir) if f.endswith(".csv")]
        if csv_files:
            output_csv_path = os.path.join(output_dir, csv_files[0])
            print(f"[✓] Output CSV: {output_csv_path}")
            return output_csv_path
        else:
            print("[!] No CSV file generated.")
            return None

    except subprocess.CalledProcessError as e:
        print(f"[!] Failed to run CICFlowMeter: {e}")
        return None

# Example usage
pcap_path = r"D:\5th year project\capturing_c\try1\captured_packets.pcap"  # <-- your .pcap file
cicflowmeter_folder = r"D:\5th year project\capturing_c\try1\model\CICFlowMeter-4.0\bin"       # <-- path to the CICFlowMeter directory

run_cicflowmeter_with_bat(pcap_path, cicflowmeter_folder)


