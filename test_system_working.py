#!/usr/bin/env python3
"""
Test script to verify SentinelTLS system is working
"""

import requests
import json
import time

def test_api_endpoints():
    """Test all API endpoints"""
    base_url = "http://localhost:8000"
    
    print("🧪 Testing SentinelTLS API Endpoints...")
    print("=" * 50)
    
    # Test 1: Health Check
    try:
        response = requests.get(f"{base_url}/health", timeout=5)
        if response.status_code == 200:
            print("✅ Health Check: OK")
            print(f"   Response: {response.json()}")
        else:
            print(f"❌ Health Check: Failed (Status {response.status_code})")
    except Exception as e:
        print(f"❌ Health Check: Error - {e}")
    
    print()
    
    # Test 2: Get Alerts
    try:
        response = requests.get(f"{base_url}/alerts", timeout=5)
        if response.status_code == 200:
            data = response.json()
            alerts = data.get('alerts', [])
            print(f"✅ Get Alerts: OK ({len(alerts)} alerts found)")
            if alerts:
                print(f"   Latest alert: {alerts[0].get('threat_type', 'Unknown')} - {alerts[0].get('confidence', 0):.1%}")
        else:
            print(f"❌ Get Alerts: Failed (Status {response.status_code})")
    except Exception as e:
        print(f"❌ Get Alerts: Error - {e}")
    
    print()
    
    # Test 3: Get Flows
    try:
        response = requests.get(f"{base_url}/flows", timeout=5)
        if response.status_code == 200:
            data = response.json()
            flows = data.get('flows', [])
            print(f"✅ Get Flows: OK ({len(flows)} flows found)")
        else:
            print(f"❌ Get Flows: Failed (Status {response.status_code})")
    except Exception as e:
        print(f"❌ Get Flows: Error - {e}")
    
    print()
    
    # Test 4: Get Statistics
    try:
        response = requests.get(f"{base_url}/statistics", timeout=5)
        if response.status_code == 200:
            stats = response.json()
            print("✅ Get Statistics: OK")
            print(f"   Total Alerts: {stats.get('threats', {}).get('total_alerts', 0)}")
            print(f"   Prevention Actions: {stats.get('prevention', {}).get('total_actions', 0)}")
        else:
            print(f"❌ Get Statistics: Failed (Status {response.status_code})")
    except Exception as e:
        print(f"❌ Get Statistics: Error - {e}")
    
    print()
    
    # Test 5: Prevention Status
    try:
        response = requests.get(f"{base_url}/prevention/status", timeout=5)
        if response.status_code == 200:
            status = response.json()
            print("✅ Prevention Status: OK")
            print(f"   System Enabled: {status.get('enabled', False)}")
        else:
            print(f"❌ Prevention Status: Failed (Status {response.status_code})")
    except Exception as e:
        print(f"❌ Prevention Status: Error - {e}")
    
    print()
    
    # Test 6: Simulate Threat Detection
    try:
        response = requests.post(f"{base_url}/analyze/live", 
                              json={"interface": "eth0", "duration": 1}, 
                              timeout=10)
        if response.status_code == 200:
            data = response.json()
            print("✅ Threat Simulation: OK")
            print(f"   Flows Analyzed: {data.get('flows_analyzed', 0)}")
            print(f"   Threats Detected: {data.get('threats_detected', 0)}")
        else:
            print(f"❌ Threat Simulation: Failed (Status {response.status_code})")
    except Exception as e:
        print(f"❌ Threat Simulation: Error - {e}")
    
    print()
    print("=" * 50)
    print("🎯 Test Complete!")

if __name__ == "__main__":
    test_api_endpoints()
