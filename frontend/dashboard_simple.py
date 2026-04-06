"""
SentinelTLS Simple Dashboard - Error-Free Version
Real-time threat monitoring with automatic prevention for high-confidence threats
"""

import streamlit as st
import pandas as pd
import requests
from datetime import datetime
import time

# Page config
st.set_page_config(
    page_title="SentinelTLS - Cybersecurity Operations Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# API base URL
API_URL = "http://localhost:8000"

# Professional CSS
st.markdown("""
<style>
    .main {
        background: linear-gradient(135deg, #0f1419 0%, #1a1f2e 100%);
        color: #e1e8ed;
    }
    .stApp {
        background: linear-gradient(135deg, #0f1419 0%, #1a1f2e 100%);
    }
    .metric-card {
        background: linear-gradient(135deg, #1e3a8a 0%, #3b82f6 100%);
        padding: 1rem;
        border-radius: 10px;
        margin: 0.5rem 0;
        border: 1px solid #3b82f6;
        box-shadow: 0 4px 15px rgba(59, 130, 246, 0.2);
    }
    .high-confidence-alert {
        background: linear-gradient(135deg, #dc2626 0%, #991b1b 100%);
        padding: 1rem;
        border-radius: 10px;
        margin: 0.5rem 0;
        border: 2px solid #ef4444;
        box-shadow: 0 4px 15px rgba(220, 38, 38, 0.3);
        color: white;
    }
</style>
""", unsafe_allow_html=True)

# Helper functions
def check_api_health():
    """Check if API is running"""
    try:
        response = requests.get(f"{API_URL}/health", timeout=5)
        return response.status_code == 200
    except:
        return False

def get_alerts(limit=50):
    """Get recent alerts from API"""
    try:
        response = requests.get(f"{API_URL}/alerts?limit={limit}", timeout=10)
        if response.status_code == 200:
            return response.json().get('alerts', [])
        return []
    except:
        return []

def get_statistics():
    """Get system statistics"""
    try:
        response = requests.get(f"{API_URL}/statistics", timeout=10)
        if response.status_code == 200:
            return response.json()
        return {}
    except:
        return {}

def get_prevention_status():
    """Get prevention system status"""
    try:
        response = requests.get(f"{API_URL}/prevention/status", timeout=10)
        if response.status_code == 200:
            return response.json()
        return {}
    except:
        return {}

def execute_prevention_action(action_type, target_ip, reason):
    """Execute prevention action"""
    try:
        payload = {
            "action_type": action_type,
            "target_ip": target_ip,
            "reason": reason
        }
        response = requests.post(f"{API_URL}/prevention/action", json=payload, timeout=10)
        
        if response.status_code == 200:
            return response.json()
        else:
            return {"status": "error", "message": f"API Error {response.status_code}"}
    except Exception as e:
        return {"status": "error", "message": str(e)}

def create_threat_badge(threat_type):
    """Create threat type badge"""
    colors = {
        "Malware C2": "#dc2626",
        "Data Exfiltration": "#f59e0b", 
        "Ransomware": "#7c3aed",
        "DDoS": "#059669",
        "Phishing": "#0891b2",
        "Normal": "#10b981"
    }
    color = colors.get(threat_type, "#6b7280")
    return f'<span style="background: {color}; color: white; padding: 0.25rem 0.75rem; border-radius: 1rem; font-size: 0.875rem;">{threat_type}</span>'

# Main application
def main():
    """Main dashboard application"""
    
    # Header
    st.markdown("""
    <div style="text-align: center; padding: 2rem 0;">
        <h1 style="color: #3b82f6; font-size: 2.5rem; margin: 0;">🛡️ SentinelTLS</h1>
        <p style="color: #9ca3af; font-size: 1.2rem; margin: 0.5rem 0;">Cybersecurity Operations Center</p>
    </div>
    """, unsafe_allow_html=True)
    
    # Check API connection
    if not check_api_health():
        st.error("❌ Cannot connect to SentinelTLS API. Please ensure the backend is running on http://localhost:8000")
        st.stop()
    
    # Auto-refresh
    if st.button("🔄 Refresh Data"):
        st.cache_data.clear()
        st.rerun()
    
    # Get data
    alerts = get_alerts(50)
    stats = get_statistics()
    prevention_status = get_prevention_status()
    
    # Key Metrics
    st.markdown("### 📊 System Overview")
    
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        total_alerts = len(alerts) if alerts else 0
        st.metric("🚨 Total Alerts", total_alerts)
    
    with col2:
        threats_detected = len([a for a in alerts if a.get('threat_type') != 'Normal']) if alerts else 0
        st.metric("⚠️ Threats Detected", threats_detected)
    
    with col3:
        prevention_actions = stats.get('prevention', {}).get('total_actions', 0)
        st.metric("🛡️ Prevention Actions", prevention_actions)
    
    with col4:
        system_status = "🟢 Active" if prevention_status.get('enabled', False) else "🔴 Inactive"
        st.metric("📡 System Status", system_status)
    
    # High-Confidence Threats with Auto-Prevention
    st.markdown("### ⚠️ High-Confidence Threats - Immediate Action Required!")
    
    high_confidence_alerts = [alert for alert in alerts if alert.get('confidence', 0) > 0.7]
    
    if high_confidence_alerts:
        for alert in high_confidence_alerts[:3]:  # Show top 3
            confidence_pct = alert.get('confidence', 0) * 100
            
            st.markdown(f"""
            <div class="high-confidence-alert">
                <h4>🚨 HIGH CONFIDENCE THREAT ({confidence_pct:.1f}%)</h4>
                <p>
                <strong>Threat:</strong> {alert.get('threat_type', 'Unknown')}<br>
                <strong>Source:</strong> {alert.get('src_ip', 'Unknown')} → <strong>Destination:</strong> {alert.get('dst_ip', 'Unknown')}<br>
                <strong>Time:</strong> {alert.get('timestamp', 'Unknown')}
                </p>
            </div>
            """, unsafe_allow_html=True)
            
            # Prevention action buttons
            col1, col2, col3, col4 = st.columns(4)
            
            with col1:
                if st.button(f"🔒 Block {alert.get('src_ip', 'IP')}", key=f"block_{alert.get('id', 'unknown')}"):
                    result = execute_prevention_action("block_ip", alert.get('src_ip', ''), f"Auto-block: {alert.get('threat_type', 'threat')} at {confidence_pct:.1f}% confidence")
                    if result.get('status') in ['success', 'executed']:
                        st.success(f"✅ Successfully blocked {alert.get('src_ip', 'IP')}")
                        st.cache_data.clear()
                    else:
                        st.error(f"❌ Failed to block {alert.get('src_ip', 'IP')}")
            
            with col2:
                if st.button(f"🐌 Throttle {alert.get('src_ip', 'IP')}", key=f"throttle_{alert.get('id', 'unknown')}"):
                    result = execute_prevention_action("throttle", alert.get('src_ip', ''), f"Auto-throttle: {alert.get('threat_type', 'threat')} at {confidence_pct:.1f}% confidence")
                    if result.get('status') in ['success', 'executed']:
                        st.success(f"✅ Successfully throttled {alert.get('src_ip', 'IP')}")
                        st.cache_data.clear()
                    else:
                        st.error(f"❌ Failed to throttle {alert.get('src_ip', 'IP')}")
            
            with col3:
                if st.button(f"🏠 Isolate Host {alert.get('src_ip', 'IP')}", key=f"isolate_{alert.get('id', 'unknown')}"):
                    result = execute_prevention_action("isolate_host", alert.get('src_ip', ''), f"Auto-isolate: {alert.get('threat_type', 'threat')} at {confidence_pct:.1f}% confidence")
                    if result.get('status') in ['success', 'executed']:
                        st.success(f"✅ Successfully isolated host {alert.get('src_ip', 'IP')}")
                        st.cache_data.clear()
                    else:
                        st.error(f"❌ Failed to isolate host {alert.get('src_ip', 'IP')}")
            
            with col4:
                if st.button(f"🚨 Alert SOC", key=f"soc_{alert.get('id', 'unknown')}"):
                    result = execute_prevention_action("alert_soc", alert.get('src_ip', ''), f"SOC alert: {alert.get('threat_type', 'threat')} at {confidence_pct:.1f}% confidence")
                    if result.get('status') in ['success', 'executed']:
                        st.success(f"✅ SOC alerted for {alert.get('src_ip', 'IP')}")
                    else:
                        st.error(f"❌ Failed to alert SOC")
    else:
        st.info("✅ No high-confidence threats detected (>70% confidence)")
    
    # Recent Alerts Table
    st.markdown("### 📋 Recent Alerts")
    
    if alerts:
        # Create DataFrame
        df = pd.DataFrame(alerts[:10])
        
        if not df.empty:
            # Add threat badges
            df['threat_badge'] = df['threat_type'].apply(create_threat_badge)
            
            # Select columns to display
            display_columns = ['timestamp', 'src_ip', 'dst_ip', 'threat_badge', 'confidence']
            available_columns = [col for col in display_columns if col in df.columns]
            
            if available_columns:
                display_df = df[available_columns].copy()
                display_df.columns = ['Time', 'Source IP', 'Destination IP', 'Threat Type', 'Confidence']
                
                # Format confidence
                if 'Confidence' in display_df.columns:
                    display_df['Confidence'] = display_df['Confidence'].apply(lambda x: f"{x:.1%}" if pd.notnull(x) else "N/A")
                
                # Display table
                st.markdown(display_df.to_html(escape=False, index=False), unsafe_allow_html=True)
            else:
                st.info("Alert data format changed")
        else:
            st.info("No alerts to display")
    else:
        st.info("📋 No recent alerts detected")
    
    # Prevention Status
    st.markdown("### 🛡️ Prevention System Status")
    
    if prevention_status:
        col1, col2, col3 = st.columns(3)
        
        with col1:
            enabled = prevention_status.get('enabled', False)
            st.metric("System Status", "🟢 Active" if enabled else "🔴 Inactive")
        
        with col2:
            active_blocks = len(prevention_status.get('active_blocks', []))
            st.metric("Active Blocks", active_blocks)
        
        with col3:
            throttled_ips = len(prevention_status.get('throttled_ips', []))
            st.metric("Throttled IPs", throttled_ips)
        
        # Recent prevention actions
        if 'actions' in prevention_status and prevention_status['actions']:
            st.markdown("#### 📋 Recent Prevention Actions")
            for action in prevention_status['actions'][:5]:
                action_type = action.get('action_type', 'Unknown')
                target = action.get('target_ip', 'Unknown')
                status = action.get('status', 'Unknown')
                timestamp = action.get('executed_at', 'Unknown')
                
                st.markdown(f"""
                <div class="metric-card">
                    <strong>{action_type.upper()}</strong> → {target}<br>
                    Status: {status} | Time: {timestamp}
                </div>
                """, unsafe_allow_html=True)
    else:
        st.warning("⚠️ Prevention system status unavailable")
    
    # Manual Prevention Actions
    st.markdown("### ⚡ Manual Prevention Actions")
    
    with st.form("manual_prevention"):
        col1, col2, col3 = st.columns(3)
        
        with col1:
            action_type = st.selectbox("Action Type", ["block_ip", "throttle", "isolate_host", "alert_soc"])
        
        with col2:
            target_ip = st.text_input("Target IP", placeholder="192.168.1.100")
        
        with col3:
            reason = st.text_input("Reason", placeholder="Suspicious activity detected")
        
        submitted = st.form_submit_button("🚀 Execute Action")
        
        if submitted and target_ip and reason:
            result = execute_prevention_action(action_type, target_ip, reason)
            if result.get('status') in ['success', 'executed']:
                st.success(f"✅ Action executed successfully")
                st.cache_data.clear()
            else:
                st.error(f"❌ Action failed: {result.get('message', 'Unknown error')}")

if __name__ == "__main__":
    main()
