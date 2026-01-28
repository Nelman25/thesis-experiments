import pandas as pd
import numpy as np 
import glob
import os
from typing import TypedDict, List, Dict, Any, Tuple
from pathlib import Path
from scapy.all import rdpcap, IP, TCP, UDP

# CONFIG
WINDOW_SIZE = 100 # packets per window
PROJECT_ROOT: Path = Path(__file__).resolve().parents[2]
PARSED_PACKETS_DIR = PROJECT_ROOT / "initial/parsed_packets"
CAPTURES_DIR = PROJECT_ROOT / "initial/captures"
FILE_CONFIG = [
  # WEB BROWSING (TCP)
  { "file": "web_train.pcapng", "label": "web_browsing", "group": 0 }, 
  { "file": "web_test.pcapng", "label": "web_browsing", "group": 1 },
  
  # VIDEO STREAMING (Mixed TPC/UDP)
  { "file": "youtube_video_train.pcapng", "label": "video_streaming", "group": 0 }, # Youtube 
  { "file": "twitch_video_test.pcapng", "label":"video_streaming", "group": 1 }, # Twitch
  
  # VoIP (Constant Stream, UDP)
  { "file": "voip_train.pcapng", "label": "voip", "group": 0 }, # Google Meet
  { "file": "voip_test.pcapng", "label": "voip", "group": 1 }, # Microsoft Teams (Web and Desktop app)
  
  # GAMING (Valorant, UDP)
  { "file": "valorant_active_gameplay.pcapng", "label": "valorant", "group": 0 }, 
]

class FlowFeatures(TypedDict):
  mean_packet_size: float
  std_packet_size: float
  min_packet_size: float
  max_packet_size: float
  total_bytes: int
  mean_iat: float 
  std_iat: float
  max_iat: float
  flow_duration: float
  packet_count: int
  protocol: int
  large_packet_ratio: float 
  burst_density: float
  mean_burst_time: float
  std_burst_time: float
  label: str

def calculate_advanced_features(iat: np.ndarray, sizes: np.ndarray) -> Dict[str, float]:
  """
  Extracts Burst and Silence metrics.
  """
  
  if len(iat) == 0:
    return {k: 0.0 for k in ["burst_density", "mean_burst_time", "std_burst_time", "mean_idle_time", "std_idle_time", "idle_ratio"]}

  # --- DYNAMIC THRESHOLDING ---
  # Critical Fix: 'Silence' is relative to the flow's speed.
  # Formula: Mean IAT + 2 Standard Deviations (Chebyshev's inequality adaptation)
  # Minimum floor: 0.05s (50ms) to prevent noise in fast streams.
  threshold = max(np.mean(iat) + 2 * np.std(iat), 0.05)

  idle_indices = np.where(iat > threshold)[0]
  
  # Silence Stats (The "Video vs Web" discriminator)
  if len(idle_indices) > 0:
    idle_times = iat[idle_indices]
    mean_idle = float(np.mean(idle_times))
    std_idle = float(np.std(idle_times)) # Video has regular silence (low std), Web is random (high std)
    total_idle_time = np.sum(idle_times)
  else:
    mean_idle = 0.0
    std_idle = 0.0
    total_idle_time = 0.0

  # Active Stats
  total_time = np.sum(iat)
  total_active_time = total_time - total_idle_time
  
  # Burst Density: Bytes per ACTIVE second.
  # Differentiates "Heavy" Video from "Light" VoIP.
  burst_density = float(np.sum(sizes)) / (total_active_time + 1e-6)
  
  return {
    "burst_density": burst_density,
    "mean_burst_time": total_active_time / (len(idle_indices) + 1),
    "std_burst_time": 0.0, # Skipped for performance
    "mean_idle_time": mean_idle,
    "std_idle_time": std_idle, 
    "idle_ratio": total_idle_time / (total_time + 1e-6)
  }
  
def process_pcap(file_path: str, label: str, group_id: int):
    print(f"Path: {file_path}")
    print(f"Processing {os.path.basename(file_path)}...")
    if not os.path.exists(file_path):
        print(f"  [ERROR] File not found: {file_path}")
        return []

    try:
        packets = rdpcap(file_path)
    except Exception as e:
        print(f"  [CRITICAL] Scapy Error: {e}")
        return []

    # Filter for IP packets only
    ip_packets = [p for p in packets if IP in p]
    if not ip_packets:
        print(f"  [WARNING] No IP packets in {file_path}")
        return []

    # Sort by time to ensure windowing is chronological
    ip_packets.sort(key=lambda x: x.time)
    
    flow_data = []
    total_packets = len(ip_packets)
    
    for i in range(0, total_packets, WINDOW_SIZE):
        window = ip_packets[i : i + WINDOW_SIZE]
        if len(window) < 10: # Drop tiny tail windows
            continue
            
        # Extract Raw Data
        timestamps = np.array([float(p.time) for p in window])
        sizes = np.array([len(p) for p in window])
        
        # 5-Tuple Info (Majority Vote)
        proto = window[0].proto if hasattr(window[0], 'proto') else 0
        
        # Derived Features
        iat = np.diff(timestamps)
        
        # Basic Stats
        mean_size = float(np.mean(sizes))
        std_size = float(np.std(sizes))
        
        # Time Stats
        duration = timestamps[-1] - timestamps[0]
        if len(iat) > 0:
            mean_iat = float(np.mean(iat))
            std_iat = float(np.std(iat))
        else:
            mean_iat, std_iat = 0.0, 0.0

        # Advanced Stats (The Thesis Features)
        adv_stats = calculate_advanced_features(iat, sizes)
        
        row = {
            "label": label,
            "group_id": group_id,       # PREVENTS LEAKAGE
            "protocol_l4": proto,       # 6=TCP, 17=UDP
            "mean_packet_size": mean_size,
            "std_packet_size": std_size,
            "mean_iat": mean_iat,
            "std_iat": std_iat,
            "flow_duration": duration,
            "packet_count": len(window),
            "burst_density": adv_stats["burst_density"],
            "mean_idle_time": adv_stats["mean_idle_time"],
            "std_idle_time": adv_stats["std_idle_time"],
            "idle_ratio": adv_stats["idle_ratio"]
        }
        flow_data.append(row)
        
    print(f"  -> Extracted {len(flow_data)} windows.")
    return flow_data  
 
# EXECUTION 
if __name__ == "__main__":
  all_data = []
  
  # 1. Setup Directory
  
  # 2. Process Files
  for config in FILE_CONFIG:
    full_path = os.path.join(CAPTURES_DIR, config["file"])
    print(f"CONFIG: {full_path}")
    
    # Fallback: Check current directory if 'captures' folder is missing
    if not os.path.exists(full_path):
      full_path = config['file']
      
    rows = process_pcap(full_path, config["label"], config["group"])
    all_data.extend(rows)
    
  # 3. Save to CSV
  if all_data:
    df = pd.DataFrame(all_data)
    output_path = os.path.join(PROJECT_ROOT, "initial", "flow_features", "final_dataset.csv")
    df.to_csv(output_path, index=False)
    
    print("\n --- FINAL DATASET REPORT --- \n")
    print(f"Total samples: {len(df)}")
    print("\nClass Distribution by Group (Leakage Check): ")
    print(df.groupby(['label', 'group_id']).size()) 
    print("\nClass Distribution: ")
    print(df.groupby('label').size())
    print("\n\n")
    df.head()
    df.info()
    print(f"\nSaved to: {output_path}")
  else: 
    print("\n[ERROR] No data extracted. Check file paths.")
