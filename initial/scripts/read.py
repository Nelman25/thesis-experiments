import pandas as pd
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[2]
PARSED_PACKETS_DIR = PROJECT_ROOT / "initial/parsed_packets"

if __name__ == "__main__":
  
    print( f"Project root directory: {PROJECT_ROOT}" )
    print( f"Data directory: {PARSED_PACKETS_DIR}" )

    voip_call = pd.read_csv(PARSED_PACKETS_DIR / "voip_call.csv")
    web_browsing = pd.read_csv(PARSED_PACKETS_DIR / "web_browsing.csv")
    video_streaming_1080p = pd.read_csv(PARSED_PACKETS_DIR / "video_streaming_1080p.csv")
    valorant_active_gameplay = pd.read_csv(PARSED_PACKETS_DIR / "valorant_active_gameplay.csv")
    valorant_idle_lobby = pd.read_csv(PARSED_PACKETS_DIR / "valorant_idle_lobby.csv")
    
    final_dataset = pd.read_csv("/home/nelman/Desktop/projects/soft-eng-experimentations/initial/flow_features/final_dataset.csv")
    
    voip_call.info()
    web_browsing.info()
    video_streaming_1080p.info()
    valorant_active_gameplay.info()
    valorant_idle_lobby.info()
    final_dataset.info()
    
    
