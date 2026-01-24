import pandas as pd
import numpy as np 
import glob
import os
from typing import TypedDict, List, Dict, Any, Tuple
from pathlib import Path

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
  label: str

PROJECT_ROOT: Path = Path(__file__).resolve().parents[2]
PARSED_PACKETS_DIR = PROJECT_ROOT / "initial/parsed_packets"

def calculate_flows_features(df: pd.DataFrame, label:str) -> pd.DataFrame:
  """Calculate flow features from packet-level DataFrame."""

  # Group by 5-tuple: Source IP, Destination IP, Source Port, Destination Port, Protocol
  groups: Any = df.groupby(['Source IP', 'Destination IP', 'Source Port', 'Destination Port', 'Protocol'])
  flow_data: List[FlowFeatures] = []
  
  for name, group in groups:
    # Group is a dataframe, name is a tuple of the grouping keys
    
    # Skip small flows (ghost flows/failed handshakes)
    
    if len(group) < 10:
      continue
    
    # Extract columns as typed numpy arrays
    sizes: np.ndarray = group["Length"].values    
    
    # Calculate packet size features
    mean_size: float = float(np.mean(sizes))
    std_size: float = float(np.std(sizes))
    min_size: float = float(np.min(sizes))
    max_size: float = float(np.max(sizes))
    total_bytes: int = int(np.sum(sizes))
    
    # Calculate Inter-Arrival Time (IAT) features
    times: np.ndarray = group["Timestamp"].values
    times.sort()
    
    iat: np.ndarray = np.diff(times)
    
    mean_iat: float = 0.0
    std_iat: float = 0.0
    max_iat: float = 0.0
    duration: float = 0.0
    
    if len(iat) > 0:
      mean_iat = float(np.mean(iat))
      std_iat = float(np.std(iat))
      max_iat = float(np.max(iat))
      duration = float(times[-1] - times[0])  
      
    # Protocol Enconding (Safe Parsing)
    # name is a tuple: (src_ip, dst_ip, src_port, dst_port, protocol)

    proto_str: str = str(name[4])
    proto_map: Dict[str, int] = {
      "TCP": 0,
      "UDP": 1,
      "OTHER": 2
    }    
    proto_code: int = proto_map.get(proto_str, 2)
    
    
    # Build the feature object (typed checked)
    feature_row: FlowFeatures = {
      'mean_packet_size': mean_size,
      'std_packet_size': std_size,
      'min_packet_size': min_size,
      'max_packet_size': max_size,
      'total_bytes': total_bytes,
      'mean_iat': mean_iat,
      'std_iat': std_iat, 
      'max_iat': max_iat,
      'flow_duration': duration,
      'packet_count': len(group),
      'protocol': proto_code,
      'label': label
    }
    
    flow_data.append(feature_row)
    
  return pd.DataFrame(flow_data)
    
    
# EXECUTION 
if __name__ == "__main__":
  files_to_process: List[Tuple[str, str]] = [
    ("voip_call.csv", "voip_call"),
    ("web_browsing.csv", "web_browsing"),
    ("video_streaming_1080p.csv", "video_streaming_1080p"),
  ]

  all_flows: List[pd.DataFrame] = []
  
  for file_name, label in files_to_process:
    file_path: Path = PARSED_PACKETS_DIR / file_name
    
    if os.path.exists(file_path):
      print(f"Processing file: {file_path} with label: {label}")
      raw_df: pd.DataFrame = pd.read_csv(file_path)
      flow_features_df: pd.DataFrame = calculate_flows_features(raw_df, label)
      all_flows.append(flow_features_df)
      print(f" -> Extracted {len(flow_features_df)} flows from {file_path}")
    else: 
      print(f"File not found: {file_path}")
      
    if all_flows:
      final_df: pd.DataFrame = pd.concat(all_flows, ignore_index=True)
      
      output_path: Path = PROJECT_ROOT / "initial/flow_features/final_dataset.csv"
      final_df.to_csv(output_path, index=False)
      print(f"Saving final dataset with {len(final_df)} flows to {output_path}")
      print(f"\n SUCCESSFULLY EXTRACTED FLOW FEATURES DATASET. READY FOR MODELING. \n")
    else: 
      print("No flow features extracted from any files.")
