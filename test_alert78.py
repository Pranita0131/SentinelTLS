#!/usr/bin/env python3
"""
Test AI on alert 78 specifically
"""

import requests

def test_alert78():
    alert_id = '78'
    print(f'Testing AI on alert {alert_id}...')
    
    # Get alert details first
    alerts_response = requests.get('http://localhost:8000/alerts?limit=100')
    if alerts_response.status_code == 200:
        alerts_data = alerts_response.json()
        alerts = alerts_data.get('alerts', [])
        alert_78 = next((a for a in alerts if str(a.get('id')) == '78'), None)
        
        if alert_78:
            print(f'Alert 78 threat type: {alert_78.get("threat_type")}')
            print(f'Alert 78 confidence: {alert_78.get("confidence")}')
            
            # Test AI on alert 78
            ai_response = requests.post(f'http://localhost:8000/alerts/{alert_id}/explain')
            if ai_response.status_code == 200:
                ai_data = ai_response.json()
                explanation = ai_data.get('explanation', '')
                print(f'AI Explanation starts with: {explanation[:100]}...')
                print(f'Full first line: {explanation.split(chr(10))[0]}')
                
                # Check if it's the right explanation
                if "Data Exfiltration" in explanation:
                    print('✅ Correct Data Exfiltration explanation')
                elif "Malware C2" in explanation:
                    print('✅ Correct Malware C2 explanation')
                elif "Ransomware" in explanation:
                    print('✅ Correct Ransomware explanation')
                else:
                    print('❌ Wrong explanation type')
            else:
                print(f'AI failed: {ai_response.status_code}')
        else:
            print('Alert 78 not found')

if __name__ == "__main__":
    test_alert78()
