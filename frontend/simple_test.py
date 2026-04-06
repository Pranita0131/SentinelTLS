import streamlit as st
import requests

st.title("🔧 Connection Test Dashboard")

API_URL = "http://localhost:8000"

# Test connection
st.write("Testing API connection...")
try:
    response = requests.get(f"{API_URL}/health", timeout=10)
    if response.status_code == 200:
        st.success("✅ API Connected Successfully!")
        data = response.json()
        st.json(data)
        
        # Test alerts
        st.write("Testing alerts...")
        alerts_response = requests.get(f"{API_URL}/alerts?limit=5")
        if alerts_response.status_code == 200:
            alerts_data = alerts_response.json()
            st.success(f"✅ Found {alerts_data.get('total_alerts', 0)} alerts")
            
            if alerts_data.get('alerts'):
                # Test AI analysis on first alert
                first_alert = alerts_data['alerts'][0]
                alert_id = str(first_alert.get('id', 'test'))
                
                st.write(f"Testing AI analysis for alert {alert_id}...")
                ai_response = requests.post(f"{API_URL}/alerts/{alert_id}/explain")
                
                if ai_response.status_code == 200:
                    ai_data = ai_response.json()
                    st.success("✅ AI Analysis Working!")
                    st.write("Explanation:", ai_data.get('explanation', 'N/A')[:200] + "...")
                else:
                    st.error(f"❌ AI Analysis Failed: {ai_response.status_code}")
        else:
            st.error(f"❌ Alerts Failed: {alerts_response.status_code}")
    else:
        st.error(f"❌ API Failed: {response.status_code}")
        st.write(response.text)
        
except Exception as e:
    st.error(f"❌ Connection Error: {e}")
