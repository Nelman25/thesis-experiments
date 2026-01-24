from scapy.all import rdpcap, IP, TCP, UDP
import pandas as pd
import os

def extract_pcap_to_csv(pcap_file_path, output_csv_name):
  print(f"Loading {pcap_file_path}... (This might take a minute)\n")
  
  try: 
    packets = rdpcap(pcap_file_path)
    
  except FileNotFoundError:
    print(f"Error: The file {pcap_file_path} was not found.\n")
    return

  print(f"Successfully loaded {len(packets)} packets. Extracting data...\n")
  
  packet_data = []
  
  for packet in packets: 
    if(packet.haslayer(IP)):
      timestamp = packet.time
      src_ip = packet[IP].src
      dst_ip = packet[IP].dst
      length = len(packet)
      
      src_port = 0
      dst_port = 0
      protocol_name = "OTHER"
      
      if packet.haslayer(TCP):
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        protocol_name = "TCP"
      elif packet.haslayer(UDP):
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
        protocol_name = "UDP"
      
      packet_data.append({
        "Timestamp": timestamp,
        "Source IP": src_ip,
        "Destination IP": dst_ip,
        "Source Port": src_port,
        "Destination Port": dst_port,
        "Protocol": protocol_name,
        "Length": length,
      })
  
  df = pd.DataFrame(packet_data)
  df.to_csv(output_csv_name, index=False)
  
  print(df)
  
  print(f"Data extraction complete. CSV saved as {output_csv_name}.\n")


if __name__ == "__main__":
  script_dir = os.path.dirname(os.path.abspath(__file__))
  project_root = os.path.dirname(script_dir)

  pcap_path = os.path.join(project_root, "captures", "valorant_idle_lobby.pcapng")
  output_csv = os.path.join(project_root, "parsed_packets", "valorant_idle_lobby.csv")
    
  extract_pcap_to_csv(pcap_path, output_csv)
