#!/usr/bin/env python3
"""
Debug AI analysis with real alert data
"""

import requests

def debug_ai():
    # Check what's actually in the alerts
    response = requests.get('http://localhost:8000/alerts?limit=5')
    if response.status_code == 200:
        data = response.json()
        alerts = data.get('alerts', [])
        print('Real alerts in database:')
        for alert in alerts:
            print(f'ID: {alert.get("id")} | Threat: {alert.get("threat_type")} | Confidence: {alert.get("confidence")}')
        
        # Test AI on the first real alert
        if alerts:
            first_alert = alerts[0]
            alert_id = str(first_alert.get('id'))
            print(f'\nTesting AI on real alert {alert_id}...')
            
            ai_response = requests.post(f'http://localhost:8000/alerts/{alert_id}/explain')
            if ai_response.status_code == 200:
                ai_data = ai_response.json()
                explanation = ai_data.get('explanation', '')
                print(f'AI Explanation starts with: {explanation[:100]}...')
                print(f'Alert threat type: {first_alert.get("threat_type")}')
                print(f'Alert data keys: {list(first_alert.keys())}')
            else:
                print(f'AI failed: {ai_response.status_code}')

if __name__ == "__main__":
    debug_ai()
