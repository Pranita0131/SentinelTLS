#!/usr/bin/env python3
"""
Show all recorded prevention actions
"""

import requests
import json
from datetime import datetime

def show_prevention_actions():
    """Display all prevention actions"""
    print("🛡️ SENTINELTLS PREVENTION ACTIONS HISTORY")
    print("=" * 60)
    
    try:
        # Get prevention status
        response = requests.get("http://localhost:8000/prevention/status", timeout=5)
        prevention_data = response.json()
        
        actions = prevention_data.get('actions', [])
        
        if actions:
            print(f"📊 Total Actions Recorded: {len(actions)}")
            print(f"🟢 System Enabled: {prevention_data.get('enabled', False)}")
            print()
            
            for i, action in enumerate(actions, 1):
                print(f"🔹 ACTION #{i}")
                print(f"   Type: {action.get('action_type', 'Unknown').upper()}")
                print(f"   Target: {action.get('target_ip', 'Unknown')}")
                print(f"   Status: {action.get('status', 'Unknown')}")
                print(f"   Time: {action.get('timestamp', 'Unknown')}")
                print(f"   Message: {action.get('message', 'No message')}")
                print()
        else:
            print("📋 No prevention actions recorded yet")
        
        print("📊 ACTIVE MEASURES:")
        print(f"   • Blocked IPs: {len(prevention_data.get('active_blocks', []))}")
        print(f"   • Throttled IPs: {len(prevention_data.get('throttled_ips', []))}")
        print(f"   • Isolated Hosts: {len(prevention_data.get('isolated_hosts', []))}")
        
        print("\n" + "=" * 60)
        print(f"📅 Last Updated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        
    except Exception as e:
        print(f"❌ Error: {e}")

if __name__ == "__main__":
    show_prevention_actions()
