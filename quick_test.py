import requests

# Test API endpoints
base_url = "http://localhost:8000"

print("Testing API endpoints...")

try:
    # Test health
    health = requests.get(f"{base_url}/health", timeout=5)
    print(f"Health: {health.status_code} - {health.json().get('status', 'Unknown')}")
    
    # Test alerts
    alerts = requests.get(f"{base_url}/alerts", timeout=5)
    print(f"Alerts: {alerts.status_code} - {len(alerts.json().get('alerts', []))} alerts")
    
    # Test prevention action
    test_action = {
        "action_type": "block_ip",
        "target_ip": "192.168.1.100",
        "reason": "Test prevention action"
    }
    prevention = requests.post(f"{base_url}/prevention/action", json=test_action, timeout=5)
    print(f"Prevention: {prevention.status_code} - {prevention.json()}")
    
except Exception as e:
    print(f"Error: {e}")
