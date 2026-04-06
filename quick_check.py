#!/usr/bin/env python3
"""
Quick API Health Check
"""

import requests

def check_api():
    try:
        response = requests.get('http://localhost:8000/health', timeout=5)
        print('Health Check Status:', response.status_code)
        if response.status_code == 200:
            data = response.json()
            print('API Status:', data.get('status', 'Unknown'))
            print('✅ API is responding correctly')
        else:
            print('❌ API not responding correctly')
    except Exception as e:
        print('❌ Connection failed:', str(e))

if __name__ == "__main__":
    check_api()
