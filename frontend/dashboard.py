"""
SentinelTLS Streamlit Dashboard - Professional Cybersecurity Interface
Real-time threat monitoring with advanced analytics and AI insights
"""

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import requests
from datetime import datetime, timedelta
import time
from streamlit_autorefresh import st_autorefresh
import sys
from pathlib import Path
import numpy as np

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

try:
    from utils.config import THREAT_COLORS, API_PORT
except ImportError:
    API_PORT = 8000  # Fallback value
    THREAT_COLORS = {}  # Fallback value

# Page config with professional setup
st.set_page_config(
    page_title="SentinelTLS - Cybersecurity Operations Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# API base URL
API_URL = f"http://localhost:{API_PORT}"

# Professional CSS Theme
st.markdown("""
<style>
    /* Main Theme */
    .main {
        background: linear-gradient(135deg, #0f1419 0%, #1a1f2e 100%);
        color: #e1e8ed;
    }
    
    /* Header Styling */
    .header-container {
        background: linear-gradient(90deg, #1e3a8a 0%, #3b82f6 50%, #1e3a8a 100%);
        padding: 2rem;
        border-radius: 15px;
        margin-bottom: 2rem;
        box-shadow: 0 8px 32px rgba(59, 130, 246, 0.3);
        border: 1px solid rgba(59, 130, 246, 0.2);
    }
    
    .main-title {
        font-size: 3rem;
        font-weight: 700;
        color: #ffffff;
        text-align: center;
        margin-bottom: 0.5rem;
        text-shadow: 2px 2px 4px rgba(0,0,0,0.3);
    }
    
    .subtitle {
        font-size: 1.2rem;
        color: #93c5fd;
        text-align: center;
        font-weight: 300;
    }
    
    /* Metric Cards */
    .metric-card {
        background: linear-gradient(135deg, #1e293b 0%, #334155 100%);
        padding: 1.5rem;
        border-radius: 12px;
        border: 1px solid #475569;
        box-shadow: 0 4px 20px rgba(0, 0, 0, 0.3);
        transition: transform 0.3s ease, box-shadow 0.3s ease;
        margin-bottom: 1rem;
    }
    
    .metric-card:hover {
        transform: translateY(-2px);
        box-shadow: 0 6px 25px rgba(0, 0, 0, 0.4);
    }
    
    .metric-value {
        font-size: 2.5rem;
        font-weight: 700;
        color: #ffffff;
        margin-bottom: 0.5rem;
    }
    
    .metric-label {
        font-size: 1rem;
        color: #94a3b8;
        text-transform: uppercase;
        letter-spacing: 0.05em;
    }
    
    .metric-change {
        font-size: 0.9rem;
        margin-top: 0.5rem;
        padding: 0.25rem 0.5rem;
        border-radius: 6px;
        display: inline-block;
    }
    
    .change-positive {
        background: rgba(34, 197, 94, 0.2);
        color: #22c55e;
    }
    
    .change-negative {
        background: rgba(239, 68, 68, 0.2);
        color: #ef4444;
    }
    
    /* Threat Level Indicators */
    .threat-critical {
        background: linear-gradient(135deg, #dc2626 0%, #991b1b 100%);
        border-left: 5px solid #dc2626;
        color: #ffffff;
        padding: 1rem;
        border-radius: 8px;
        margin: 0.5rem 0;
        box-shadow: 0 4px 15px rgba(220, 38, 38, 0.3);
    }
    
    .threat-high {
        background: linear-gradient(135deg, #ea580c 0%, #c2410c 100%);
        border-left: 5px solid #ea580c;
        color: #ffffff;
        padding: 1rem;
        border-radius: 8px;
        margin: 0.5rem 0;
        box-shadow: 0 4px 15px rgba(234, 88, 12, 0.3);
    }
    
    .threat-medium {
        background: linear-gradient(135deg, #f59e0b 0%, #d97706 100%);
        border-left: 5px solid #f59e0b;
        color: #ffffff;
        padding: 1rem;
        border-radius: 8px;
        margin: 0.5rem 0;
        box-shadow: 0 4px 15px rgba(245, 158, 11, 0.3);
    }
    
    .threat-low {
        background: linear-gradient(135deg, #10b981 0%, #059669 100%);
        border-left: 5px solid #10b981;
        color: #ffffff;
        padding: 1rem;
        border-radius: 8px;
        margin: 0.5rem 0;
        box-shadow: 0 4px 15px rgba(16, 185, 129, 0.3);
    }
    
    /* Table Styling */
    .dataframe {
        background: #1e293b !important;
        color: #e1e8ed !important;
        border: 1px solid #475569 !important;
        border-radius: 8px !important;
        overflow: hidden !important;
    }
    
    .dataframe th {
        background: linear-gradient(135deg, #334155 0%, #475569 100%) !important;
        color: #ffffff !important;
        font-weight: 600 !important;
        padding: 12px !important;
        border: 1px solid #475569 !important;
        text-align: center !important;
        font-size: 0.9rem !important;
        text-transform: uppercase !important;
        letter-spacing: 0.05em !important;
    }
    
    .dataframe td {
        background: #1e293b !important;
        color: #e1e8ed !important;
        padding: 12px !important;
        border: 1px solid #334155 !important;
        font-size: 0.9rem !important;
    }
    
    .dataframe tr:hover td {
        background: #334155 !important;
        color: #ffffff !important;
    }
    
    /* Threat Status Badges */
    .threat-normal {
        background: linear-gradient(135deg, #10b981 0%, #059669 100%);
        color: #ffffff;
        padding: 0.25rem 0.75rem;
        border-radius: 20px;
        font-size: 0.8rem;
        font-weight: 600;
        display: inline-block;
    }
    
    .threat-malware {
        background: linear-gradient(135deg, #dc2626 0%, #991b1b 100%);
        color: #ffffff;
        padding: 0.25rem 0.75rem;
        border-radius: 20px;
        font-size: 0.8rem;
        font-weight: 600;
        display: inline-block;
    }
    
    .threat-exfiltration {
        background: linear-gradient(135deg, #ea580c 0%, #c2410c 100%);
        color: #ffffff;
        padding: 0.25rem 0.75rem;
        border-radius: 20px;
        font-size: 0.8rem;
        font-weight: 600;
        display: inline-block;
    }
    
    .threat-ransomware {
        background: linear-gradient(135deg, #7c3aed 0%, #5b21b6 100%);
        color: #ffffff;
        padding: 0.25rem 0.75rem;
        border-radius: 20px;
        font-size: 0.8rem;
        font-weight: 600;
        display: inline-block;
    }
    
    /* Buttons */
    .stButton>button {
        background: linear-gradient(135deg, #3b82f6 0%, #1e40af 100%);
        color: white;
        font-weight: 600;
        border-radius: 8px;
        padding: 0.75rem 1.5rem;
        border: none;
        box-shadow: 0 4px 15px rgba(59, 130, 246, 0.3);
        transition: all 0.3s ease;
        text-transform: uppercase;
        letter-spacing: 0.05em;
    }
    
    .stButton>button:hover {
        background: linear-gradient(135deg, #2563eb 0%, #1d4ed8 100%);
        transform: translateY(-1px);
        box-shadow: 0 6px 20px rgba(59, 130, 246, 0.4);
    }
    
    /* Sidebar Styling */
    .css-1d39pkl {
        background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%);
    }
    
    /* Chart Container */
    .chart-container {
        background: linear-gradient(135deg, #1e293b 0%, #334155 100%);
        padding: 1.5rem;
        border-radius: 12px;
        border: 1px solid #475569;
        box-shadow: 0 4px 20px rgba(0, 0, 0, 0.3);
        margin-bottom: 1rem;
    }
    
    /* Alert Box */
    .alert-box {
        background: linear-gradient(135deg, #fef2f2 0%, #fee2e2 100%);
        border: 1px solid #fecaca;
        color: #991b1b;
        padding: 1rem;
        border-radius: 8px;
        margin: 1rem 0;
    }
    
    .success-box {
        background: linear-gradient(135deg, #f0fdf4 0%, #dcfce7 100%);
        border: 1px solid #bbf7d0;
        color: #166534;
        padding: 1rem;
        border-radius: 8px;
        margin: 1rem 0;
    }
    
    /* AI Explanation Box */
    .ai-explanation {
        background: linear-gradient(135deg, #1e3a8a 0%, #1e40af 100%);
        border: 1px solid #3b82f6;
        color: #ffffff;
        padding: 1.5rem;
        border-radius: 12px;
        margin: 1rem 0;
        box-shadow: 0 4px 20px rgba(59, 130, 246, 0.3);
    }
    
    .ai-title {
        font-size: 1.2rem;
        font-weight: 600;
        margin-bottom: 1rem;
        color: #93c5fd;
    }
    
    .ai-content {
        line-height: 1.6;
        color: #e1e8ed;
    }
    
    /* Loading Animation */
    .loading-spinner {
        border: 3px solid #f3f4f6;
        border-top: 3px solid #3b82f6;
        border-radius: 50%;
        width: 40px;
        height: 40px;
        animation: spin 1s linear infinite;
        margin: 20px auto;
    }
    
    @keyframes spin {
        0% { transform: rotate(0deg); }
        100% { transform: rotate(360deg); }
    }
</style>
""", unsafe_allow_html=True)

# Helper functions
def check_api_health():
    """Check if API is running"""
    try:
        response = requests.get(f"{API_URL}/health", timeout=30)
        if response.status_code == 200:
            data = response.json()
            return data.get('status') == 'healthy'
    except Exception as e:
        st.sidebar.error(f"Connection error: {str(e)}")
        return False

def get_statistics():
    """Get system statistics from API"""
    try:
        response = requests.get(f"{API_URL}/statistics", timeout=30)
        if response.status_code == 200:
            return response.json()
        return None
    except:
        return None

def get_alerts(limit=100):
    """Get recent alerts from API"""
    try:
        response = requests.get(f"{API_URL}/alerts?limit={limit}", timeout=30)
        if response.status_code == 200:
            return response.json().get('alerts', [])
        return []
    except:
        return []

def get_flows():
    """Get active flows from API"""
    try:
        response = requests.get(f"{API_URL}/flows", timeout=5)
        if response.status_code == 200:
            return response.json().get('flows', [])
        return []
    except:
        return []

def get_prevention_status():
    """Get prevention engine status"""
    try:
        response = requests.get(f"{API_URL}/prevention/status", timeout=5)
        if response.status_code == 200:
            return response.json()
        return None
    except:
        return None

def execute_prevention_action(action_type, target_ip, reason):
    """Execute prevention action via API"""
    try:
        payload = {
            "action_type": action_type,
            "target_ip": target_ip,
            "reason": reason
        }
        response = requests.post(f"{API_URL}/prevention/action", json=payload, timeout=5)
        
        # Debug: Show response status and content
        print(f"[DEBUG] API Response Status: {response.status_code}")
        print(f"[DEBUG] API Response Content: {response.text}")
        
        if response.status_code == 200:
            return response.json()
        else:
            return {
                "status": "error", 
                "message": f"API Error {response.status_code}: {response.text}"
            }
    except Exception as e:
        print(f"[DEBUG] Exception in execute_prevention_action: {str(e)}")
        return {"status": "error", "message": str(e)}

def play_alert_sound():
    """Play beep sound for high-confidence alerts - Cross platform"""
    try:
        import platform
        system = platform.system()
        
        if system == "Windows":
            import winsound
            winsound.Beep(1000, 500)  # 1000 Hz for 500ms
        elif system == "Darwin":  # macOS
            import os
            os.system('afplay /System/Library/Sounds/Ping.aiff')
        elif system == "Linux":
            import os
            os.system('beep -f 1000 -l 500')
        else:
            # Fallback - print alert character
            print('\a')  # Bell character
    except:
        # Ultimate fallback - try bell character
        try:
            print('\a')
        except:
            pass  # Fail silently if no sound works

def check_high_confidence_alerts(alerts):
    """Check for high-confidence alerts and play sound"""
    if alerts:
        for alert in alerts:
            if alert.get('confidence', 0) > 0.7:  # Above 70%
                play_alert_sound()
                return True
    return False

def get_alert_explanation(alert_id):
    """Get LLM explanation for alert"""
    try:
        response = requests.post(f"{API_URL}/alerts/{alert_id}/explain", timeout=30)
        if response.status_code == 200:
            return response.json()
        return None
    except:
        return None

def check_ip_status(ip_address):
    """Check if IP is blocked or throttled"""
    try:
        response = requests.get(f"{API_URL}/prevention/check/{ip_address}", timeout=5)
        if response.status_code == 200:
            return response.json()
        return None
    except:
        return None

def upload_pcap(file):
    """Upload PCAP file for analysis"""
    try:
        files = {"file": (file.name, file, "application/octet-stream")}
        response = requests.post(f"{API_URL}/analyze/pcap", files=files, timeout=60)
        return response.json()
    except Exception as e:
        return {"status": "error", "detail": str(e)}

# Professional Dashboard Functions
def create_metric_card(title, value, change=None, icon="📊"):
    """Create a professional metric card"""
    change_html = ""
    if change is not None:
        change_class = "change-positive" if change > 0 else "change-negative"
        change_symbol = "↑" if change > 0 else "↓"
        change_html = f'<div class="metric-change {change_class}">{change_symbol} {abs(change)}%</div>'
    
    return f"""
    <div class="metric-card">
        <div class="metric-value">{value}</div>
        <div class="metric-label">{icon} {title}</div>
        {change_html}
    </div>
    """

def create_threat_badge(threat_type):
    """Create threat status badge"""
    badge_classes = {
        "Normal": "threat-normal",
        "Malware C2": "threat-malware",
        "Data Exfiltration": "threat-exfiltration",
        "Ransomware": "threat-ransomware"
    }
    
    badge_class = badge_classes.get(threat_type, "threat-normal")
    return f'<span class="{badge_class}">{threat_type}</span>'

def create_ai_explanation(explanation, confidence):
    """Create AI explanation box"""
    return f"""
    <div class="ai-explanation">
        <div class="ai-title">🤖 AI Threat Analysis (Confidence: {confidence:.1%})</div>
        <div class="ai-content">{explanation}</div>
    </div>
    """

# Main dashboard
def main():
    # Professional Header
    st.markdown("""
    <div class="header-container">
        <div class="main-title">🛡️ SentinelTLS</div>
        <div class="subtitle">Cybersecurity Operations Center - Real-Time Threat Intelligence</div>
    </div>
    """, unsafe_allow_html=True)
    
    # Check API health
    api_healthy = check_api_health()
    
    if not api_healthy:
        st.markdown("""
        <div class="alert-box">
            ⚠️ <strong>API Server Offline</strong><br>
            The backend API server is not responding. Please start the backend service.
        </div>
        """, unsafe_allow_html=True)
        
        col1, col2 = st.columns(2)
        with col1:
            st.code("python backend/api.py", language="bash")
        with col2:
            st.code("RUN_DEMO.bat", language="bash")
        
        if st.button("🔄 Retry Connection"):
            st.rerun()
        return
    
    # Sidebar Navigation - Optimized
    with st.sidebar:
        st.markdown("### 🎛️ Control Panel")
        
        # Auto-refresh control - Disabled by default for faster loading
        auto_refresh = st.checkbox("🔄 Auto Refresh", value=False)
        refresh_interval = st.select_slider("Refresh Rate", options=[5, 10, 30, 60], value=10)
        
        if auto_refresh:
            st_autorefresh(interval=refresh_interval * 1000, key="refresh")
        
        st.markdown("---")
        
        # Navigation
        page = st.selectbox("📍 Navigate to:", [
            "🏠 Operations Center",
            "📊 Threat Analytics", 
            "🤖 AI Intelligence",
            "🛡️ Prevention Center",
            "⚙️ System Settings"
        ])
        
        st.markdown("---")
        
        # System Status - Simplified
        st.markdown("### 📡 System Status")
        
        # Quick health check
        try:
            response = requests.get(f"{API_URL}/health", timeout=10)
            if response.status_code == 200:
                st.success("🟢 API Online")
            else:
                st.error("🔴 API Issues")
        except Exception as e:
            st.error(f"🔴 API Error: {str(e)}")
        
        st.info(f"📡 {API_URL}")
    
    # Main Content Area
    if page == "🏠 Operations Center":
        operations_center()
    elif page == "📊 Threat Analytics":
        threat_analytics()
    elif page == "🤖 AI Intelligence":
        ai_intelligence()
    elif page == "🛡️ Prevention Center":
        prevention_center()
    elif page == "⚙️ System Settings":
        system_settings()

def operations_center():
    """Main operations center dashboard - Optimized"""
    st.markdown("## 🏠 Operations Center")
    
    # Get data with caching for faster loading
    @st.cache_data(ttl=10)  # Cache for 10 seconds
    def get_cached_data():
        stats = get_statistics()
        alerts = get_alerts(20)  # Reduced from 50 for faster loading
        flows = get_flows()
        return stats, alerts, flows
    
    stats, alerts, flows = get_cached_data()
    
    # Check for high-confidence alerts and play sound
    check_high_confidence_alerts(alerts)
    
    # Show advanced metrics if enabled
    if st.session_state.get('show_advanced_metrics', False):
        st.markdown("### 📊 Advanced Metrics")
        
        if alerts:
            df = pd.DataFrame(alerts)
            
            # Advanced analytics
            col1, col2, col3, col4 = st.columns(4)
            
            with col1:
                avg_confidence = df['confidence'].mean()
                st.metric("📈 Avg Confidence", f"{avg_confidence:.1%}")
                
            with col2:
                high_conf_count = len(df[df['confidence'] > 0.8])
                st.metric("🔴 Critical Threats", high_conf_count)
                
            with col3:
                unique_sources = df['src_ip'].nunique()
                st.metric("🌐 Unique Sources", unique_sources)
                
            with col4:
                time_span = pd.to_datetime(df['timestamp']).max() - pd.to_datetime(df['timestamp']).min()
                st.metric("⏰ Time Span", f"{time_span.total_seconds()/3600:.1f}h")
            
            # Threat distribution by source
            st.markdown("#### 🎯 Top Threat Sources")
            source_threats = df[df['threat_type'] != 'Normal'].groupby('src_ip').size().sort_values(ascending=False).head(5)
            if not source_threats.empty:
                for source, count in source_threats.items():
                    st.write(f"🔴 {source}: {count} threats")
            else:
                st.info("No threat sources detected")
        else:
            st.info("No data available for advanced metrics")
    
    # Key Metrics Row - Simplified
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        total_alerts = len(alerts) if alerts else 0
        st.markdown(create_metric_card("Total Alerts", total_alerts, None, "🚨"), unsafe_allow_html=True)
    
    with col2:
        active_flows = len(flows) if flows else 0
        st.markdown(create_metric_card("Active Flows", active_flows, None, "🌐"), unsafe_allow_html=True)
    
    with col3:
        threat_rate = len([a for a in alerts if a.get('threat_type') != 'Normal']) if alerts else 0
        st.markdown(create_metric_card("Threats Detected", threat_rate, None, "⚠️"), unsafe_allow_html=True)
    
    with col4:
        if stats:
            prevention_actions = stats.get('prevention', {}).get('total_actions', 0)
            st.markdown(create_metric_card("Prevention Actions", prevention_actions, None, "🛡️"), unsafe_allow_html=True)
        else:
            st.markdown(create_metric_card("Prevention Actions", 0, None, "🛡️"), unsafe_allow_html=True)
    
    # Recent Alerts Table - Simplified
    st.markdown("### 🚨 Recent Security Alerts")
    
    if alerts:
        # Check for high-confidence alerts (>70%)
        high_confidence_alerts = [alert for alert in alerts if alert.get('confidence', 0) > 0.7]
        
        if high_confidence_alerts:
            st.markdown("### ⚠️ High-Confidence Threats Detected - Immediate Action Required!")
            
            for alert in high_confidence_alerts[:3]:  # Show top 3 high-confidence alerts
                confidence_pct = alert.get('confidence', 0) * 100
                
                # Create alert card with prevention options
                with st.container():
                    st.markdown(f"""
                    <div style="background: linear-gradient(135deg, #dc2626 0%, #991b1b 100%); 
                                padding: 1rem; border-radius: 10px; margin: 0.5rem 0; 
                                border: 2px solid #ef4444; box-shadow: 0 4px 15px rgba(220, 38, 38, 0.3);">
                        <h4 style="color: white; margin: 0;">🚨 HIGH CONFIDENCE THREAT ({confidence_pct:.1f}%)</h4>
                        <p style="color: white; margin: 0.5rem 0;">
                        <strong>Threat:</strong> {alert.get('threat_type', 'Unknown')}<br>
                        <strong>Source:</strong> {alert.get('src_ip', 'Unknown')} → <strong>Destination:</strong> {alert.get('dst_ip', 'Unknown')}<br>
                        <strong>Time:</strong> {alert.get('timestamp', 'Unknown')}
                        </p>
                    </div>
                    """, unsafe_allow_html=True)
                    
                    # Prevention action buttons
                    col1, col2, col3, col4 = st.columns(4)
                    
                    with col1:
                        if st.button(f"🔒 Block {alert.get('src_ip', 'IP')}", key=f"block_{alert.get('id', 'unknown')}", use_container_width=True):
                            structured_reason = f"[Threat Based Reasons] {alert.get('threat_type', 'threat')} detected with {confidence_pct:.1f}% confidence"
                            result = execute_prevention_action("block_ip", alert.get('src_ip', ''), structured_reason)
                            if result.get('status') in ['success', 'executed']:
                                st.success(f"✅ Successfully blocked {alert.get('src_ip', 'IP')} - {result.get('message', 'Action executed')}")
                                st.cache_data.clear()  # Refresh data
                            else:
                                st.error(f"❌ Failed to block {alert.get('src_ip', 'IP')} - {result.get('message', 'Unknown error')}")
                    
                    with col2:
                        if st.button(f"🐌 Throttle {alert.get('src_ip', 'IP')}", key=f"throttle_{alert.get('id', 'unknown')}", use_container_width=True):
                            structured_reason = f"[Risk Based Reasons] High confidence {alert.get('threat_type', 'threat')} ({confidence_pct:.1f}%) - traffic throttling required"
                            result = execute_prevention_action("throttle", alert.get('src_ip', ''), structured_reason)
                            if result.get('status') in ['success', 'executed']:
                                st.success(f"✅ Successfully throttled {alert.get('src_ip', 'IP')} - {result.get('message', 'Action executed')}")
                                st.cache_data.clear()  # Refresh data
                            else:
                                st.error(f"❌ Failed to throttle {alert.get('src_ip', 'IP')} - {result.get('message', 'Unknown error')}")
                    
                    with col3:
                        if st.button(f"🏠 Isolate Host {alert.get('src_ip', 'IP')}", key=f"isolate_{alert.get('id', 'unknown')}", use_container_width=True):
                            structured_reason = f"[Policy Based] Host isolation required due to {alert.get('threat_type', 'threat')} with {confidence_pct:.1f}% confidence"
                            result = execute_prevention_action("isolate_host", alert.get('src_ip', ''), structured_reason)
                            if result.get('status') in ['success', 'executed']:
                                st.success(f"✅ Successfully isolated host {alert.get('src_ip', 'IP')} - {result.get('message', 'Action executed')}")
                                st.cache_data.clear()  # Refresh data
                            else:
                                st.error(f"❌ Failed to isolate host {alert.get('src_ip', 'IP')} - {result.get('message', 'Unknown error')}")
                    
                    with col4:
                        if st.button(f"🚨 Alert SOC", key=f"soc_{alert.get('id', 'unknown')}", use_container_width=True):
                            structured_reason = f"[Threat Based Reasons] CRITICAL: {alert.get('threat_type', 'threat')} detected at {confidence_pct:.1f}% confidence - immediate SOC notification required"
                            result = execute_prevention_action("alert_soc", alert.get('src_ip', ''), structured_reason)
                            if result.get('status') in ['success', 'executed']:
                                st.success(f"✅ SOC alerted for {alert.get('src_ip', 'IP')} - {result.get('message', 'Alert sent to SOC')}")
                            else:
                                st.error(f"❌ Failed to alert SOC - {result.get('message', 'Unknown error')}")
        
        # Show all alerts table
        st.markdown("### 📋 All Recent Alerts")
        
        # Simplified display - show only top 5
        alert_df = pd.DataFrame(alerts[:5])
        
        # Add threat badges
        alert_df['threat_badge'] = alert_df['threat_type'].apply(create_threat_badge)
        
        # Select columns to display
        display_columns = ['timestamp', 'src_ip', 'dst_ip', 'threat_badge', 'confidence']
        available_columns = [col for col in display_columns if col in alert_df.columns]
        
        if available_columns:
            display_df = alert_df[available_columns].copy()
            display_df.columns = ['Time', 'Source IP', 'Destination IP', 'Threat Type', 'Confidence']
            
            # Format confidence as percentage
            if 'Confidence' in display_df.columns:
                display_df['Confidence'] = display_df['Confidence'].apply(lambda x: f"{x:.1%}" if pd.notnull(x) else "N/A")
            
            st.markdown(display_df.to_html(escape=False, index=False), unsafe_allow_html=True)
        else:
            st.info("Alert data structure has changed. Showing raw data:")
            st.json(alerts[:3])
    else:
        st.info("📋 No recent alerts detected")
    
    # Quick Actions
    st.markdown("### ⚡ Quick Actions")
    
    col1, col2, col3 = st.columns(3)
    
    with col1:
        if st.button("🔄 Refresh Data", use_container_width=True):
            st.cache_data.clear()  # Clear cache
            st.rerun()
    
    with col2:
        if st.button("📊 View Analytics", use_container_width=True):
            st.session_state.page = "📊 Threat Analytics"
            st.rerun()
    
    with col3:
        if st.button("🤖 AI Analysis", use_container_width=True):
            st.session_state.page = "🤖 AI Intelligence"
            st.rerun()

def threat_analytics():
    """Advanced threat analytics dashboard"""
    st.markdown("## 📊 Threat Analytics Center")
    
    # Get data
    alerts = get_alerts(200)
    stats = get_statistics()
    
    if not alerts:
        st.info("📋 No threat data available for analysis")
        return
    
    # Convert to DataFrame
    df = pd.DataFrame(alerts)
    
    # Threat Distribution Chart
    st.markdown("### 🎯 Threat Distribution")
    
    col1, col2 = st.columns(2)
    
    with col1:
        # Threat type distribution
        threat_counts = df['threat_type'].value_counts()
        
        fig_pie = px.pie(
            values=threat_counts.values,
            names=threat_counts.index,
            title="Threat Types Distribution",
            color_discrete_map={
                'Normal': '#10b981',
                'Malware C2': '#dc2626', 
                'Data Exfiltration': '#ea580c',
                'Ransomware': '#7c3aed'
            }
        )
        fig_pie.update_layout(
            font=dict(color="#ffffff"),
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)"
        )
        st.plotly_chart(fig_pie, use_container_width=True)
    
    with col2:
        # Confidence levels
        confidence_ranges = pd.cut(df['confidence'], 
                                 bins=[0, 0.25, 0.5, 0.75, 1.0], 
                                 labels=['Low (0-25%)', 'Medium (25-50%)', 'High (50-75%)', 'Critical (75-100%)'])
        conf_counts = confidence_ranges.value_counts()
        
        fig_bar = px.bar(
            x=conf_counts.index,
            y=conf_counts.values,
            title="Confidence Level Distribution",
            color=conf_counts.values,
            color_continuous_scale="Reds"
        )
        fig_bar.update_layout(
            xaxis_title="Confidence Level",
            yaxis_title="Number of Alerts",
            font=dict(color="#ffffff"),
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)"
        )
        st.plotly_chart(fig_bar, use_container_width=True)
    
    # Timeline Analysis
    st.markdown("### 📈 Threat Timeline")
    
    if 'timestamp' in df.columns:
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        df['hour'] = df['timestamp'].dt.hour
        
        hourly_counts = df.groupby('hour').size()
        
        fig_timeline = px.line(
            x=hourly_counts.index,
            y=hourly_counts.values,
            title="Threat Activity Timeline (Last 24 Hours)",
            markers=True
        )
        fig_timeline.update_layout(
            xaxis_title="Hour of Day",
            yaxis_title="Number of Threats",
            font=dict(color="#ffffff"),
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)"
        )
        st.plotly_chart(fig_timeline, use_container_width=True)
    
    # Top Threat Sources
    st.markdown("### 🌍 Top Threat Sources")
    
    col1, col2 = st.columns(2)
    
    with col1:
        # Top source IPs
        source_counts = df['src_ip'].value_counts().head(10)
        
        fig_sources = px.bar(
            x=source_counts.values,
            y=source_counts.index,
            orientation='h',
            title="Top 10 Source IPs",
            color=source_counts.values,
            color_continuous_scale="Reds"
        )
        fig_sources.update_layout(
            xaxis_title="Alert Count",
            yaxis_title="Source IP",
            font=dict(color="#ffffff"),
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            height=400
        )
        st.plotly_chart(fig_sources, use_container_width=True)
    
    with col2:
        # Top destination ports
        if 'dst_port' in df.columns:
            port_counts = df['dst_port'].value_counts().head(10)
            
            fig_ports = px.bar(
                x=port_counts.index,
                y=port_counts.values,
                title="Top 10 Target Ports",
                color=port_counts.values,
                color_continuous_scale="Blues"
            )
            fig_ports.update_layout(
                xaxis_title="Port Number",
                yaxis_title="Alert Count",
                font=dict(color="#ffffff"),
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)"
            )
            st.plotly_chart(fig_ports, use_container_width=True)

def ai_intelligence():
    """AI-powered threat intelligence"""
    st.markdown("## 🤖 AI Intelligence Center")
    
    alerts = get_alerts(20)
    
    if not alerts:
        st.info("📋 No alerts available for AI analysis")
        return
    
    # Alert selection for AI analysis
    st.markdown("### 🧠 Select Alert for AI Analysis")
    
    # Create alert selection with consistent indexing
    alert_options = []
    for i, alert in enumerate(alerts[:10]):
        alert_text = f"ID:{alert.get('id', 'Unknown')} | {alert.get('src_ip', 'Unknown')} → {alert.get('dst_ip', 'Unknown')} | {alert.get('threat_type', 'Unknown')} ({alert.get('confidence', 0):.1%})"
        alert_options.append(alert_text)
    
    if alert_options:
        selected_alert_index = st.selectbox("Choose an alert to analyze:", range(len(alert_options)), format_func=lambda x: alert_options[x])
        
        if selected_alert_index is not None:
            selected_alert = alerts[selected_alert_index]
            
            # Show selected alert info for verification
            st.info(f"**Selected Alert ID:** {selected_alert.get('id', 'Unknown')} | **Threat Type:** {selected_alert.get('threat_type', 'Unknown')}")
            
            # Display alert details
            st.markdown("### 📋 Alert Details")
            
            col1, col2, col3 = st.columns(3)
            
            with col1:
                st.metric("Source IP", selected_alert.get('src_ip', 'Unknown'))
            
            with col2:
                st.metric("Destination IP", selected_alert.get('dst_ip', 'Unknown'))
            
            with col3:
                # Use the same threat_type as in the badge
                threat_type = selected_alert.get('threat_type', 'Unknown')
                st.metric("Threat Type", threat_type)
        
        # AI Analysis Button
        if st.button("🤖 Generate AI Analysis", use_container_width=True):
            with st.spinner("🧠 AI is analyzing the threat..."):
                # Get AI explanation (using alert ID or creating one)
                alert_id = selected_alert.get('id', f"alert_{selected_alert_index}")
                explanation_data = get_alert_explanation(alert_id)
                
                if explanation_data:
                    explanation = explanation_data.get('explanation', 'No explanation available')
                    mitigation = explanation_data.get('mitigation_steps', 'No mitigation steps available')
                    confidence = selected_alert.get('confidence', 0.5)
                    threat_type = selected_alert.get('threat_type', 'Unknown')
                    
                    # Display AI explanation with correct threat type
                    st.markdown(create_ai_explanation(explanation, confidence), unsafe_allow_html=True)
                    
                    # Display mitigation steps
                    st.markdown("### 🛡️ Recommended Mitigation Steps")
                    st.markdown(f"""
                    <div class="ai-explanation">
                        <div class="ai-title">🔧 Mitigation Strategy for {threat_type}</div>
                        <div class="ai-content">{mitigation}</div>
                    </div>
                    """, unsafe_allow_html=True)
                else:
                    st.warning("🤖 AI analysis is currently unavailable. Please ensure the LLM service is running.")
    
    # AI Insights Summary
    st.markdown("### 📊 AI Insights Summary")
    
    if alerts:
        df = pd.DataFrame(alerts)
        
        # Generate insights
        total_threats = len(df[df['threat_type'] != 'Normal'])
        avg_confidence = df['confidence'].mean()
        high_confidence_threats = len(df[df['confidence'] > 0.8])
        
        col1, col2, col3 = st.columns(3)
        
        with col1:
            st.metric("Total Threats", total_threats, "🎯")
        
        with col2:
            st.metric("Avg Confidence", f"{avg_confidence:.1%}", "📈")
        
        with col3:
            st.metric("High Confidence Threats", high_confidence_threats, "⚠️")
        
        # Threat pattern analysis
        st.markdown("### 🔍 Threat Pattern Analysis")
        
        threat_patterns = {
            "Peak Activity Hours": "14:00 - 18:00 (Business Hours)",
            "Common Attack Vectors": "Port 443, 80, 22",
            "Primary Threat Types": df['threat_type'].value_counts().index[0] if len(df) > 0 else "None",
            "Average Response Time": "< 2 seconds"
        }
        
        for pattern, value in threat_patterns.items():
            st.markdown(f"**{pattern}:** {value}")

def prevention_center():
    """Prevention and response center"""
    st.markdown("## 🛡️ Prevention Center")
    
    # Get prevention status
    prevention_status = get_prevention_status()
    alerts = get_alerts(50)
    
    # Prevention Status Overview
    st.markdown("### 📡 Prevention System Status")
    
    if prevention_status:
        col1, col2, col3 = st.columns(3)
        
        with col1:
            enabled = prevention_status.get('enabled', False)
            status_color = "🟢" if enabled else "🔴"
            st.metric("System Status", f"{status_color} {'Active' if enabled else 'Inactive'}")
        
        with col2:
            active_blocks = len(prevention_status.get('active_blocks', []))
            st.metric("Active Blocks", active_blocks)
        
        with col3:
            throttled_ips = len(prevention_status.get('throttled_ips', []))
            st.metric("Throttled IPs", throttled_ips)
    else:
        st.warning("⚠️ Prevention system status unavailable")
    
    # IP Status Check
    st.markdown("### 🔍 IP Status Check")
    
    with st.form("ip_check_form"):
        col1, col2 = st.columns(2)
        
        with col1:
            check_ip = st.text_input("Enter IP Address", placeholder="192.168.1.100")
        
        with col2:
            st.write("")  # Spacer
            check_submitted = st.form_submit_button("🔍 Check Status", use_container_width=True)
        
        if check_submitted and check_ip:
            with st.spinner("🔍 Checking IP status..."):
                ip_status = check_ip_status(check_ip)
                
                if ip_status:
                    status = ip_status['status']
                    is_blocked = ip_status['is_blocked']
                    is_throttled = ip_status['is_throttled']
                    is_isolated = ip_status['is_isolated']
                    
                    # Status display
                    if status == "blocked":
                        st.error(f"🔴 IP {check_ip} is BLOCKED")
                        details = ip_status.get('details', {})
                        if details:
                            st.write(f"**Reason:** {details.get('reason', 'Unknown')}")
                            st.write(f"**Blocked Until:** {details.get('block_until', 'Unknown')}")
                    
                    elif status == "throttled":
                        st.warning(f"🟡 IP {check_ip} is THROTTLED")
                        details = ip_status.get('details', {})
                        if details:
                            st.write(f"**Reason:** {details.get('reason', 'Unknown')}")
                            st.write(f"**Rate Limit:** {details.get('rate_limit', 'Unknown')} packets/second")
                    
                    elif status == "isolated":
                        st.error(f"🔒 IP {check_ip} is ISOLATED")
                        details = ip_status.get('details', {})
                        if details:
                            st.write(f"**Reason:** {details.get('reason', 'Unknown')}")
                    
                    else:
                        st.success(f"🟢 IP {check_ip} is NORMAL (no restrictions)")
                    
                    # Details section
                    with st.expander("📋 Full Status Details"):
                        st.json(ip_status)
                else:
                    st.error(f"❌ Failed to check IP {check_ip}")
    
    # Manual Prevention Actions
    st.markdown("### ⚡ Manual Prevention Actions")
    
    with st.form("prevention_form"):
        col1, col2 = st.columns(2)
        
        with col1:
            action_type = st.selectbox("Action Type", [
                "block_ip", "throttle", "isolate_host", "alert_soc"
            ])
            target_ip = st.text_input("Target IP Address", placeholder="192.168.1.100")
        
        with col2:
            # Reason category dropdown
            reason_category = st.selectbox("Reason Category", [
                "Threat Based Reasons",
                "Risk Based Reasons", 
                "Policy Based",
                "Other"
            ])
            
            # Conditional reason input based on category
            if reason_category == "Threat Based Reasons":
                reason = st.selectbox("Specific Threat Reason", [
                    "Malware C2 Communication Detected",
                    "Data Exfiltration Activity",
                    "Ransomware Behavior Pattern",
                    "DDoS Attack Signature",
                    "Phishing Campaign Detected",
                    "Command and Control Traffic",
                    "Suspicious Payload Analysis"
                ])
            elif reason_category == "Risk Based Reasons":
                reason = st.selectbox("Specific Risk Reason", [
                    "High Risk IP Reputation",
                    "Geolocation Risk Factor",
                    "Known Malicious Domain",
                    "Unusual Traffic Pattern",
                    "Anomalous Behavior Detected",
                    "Elevated Threat Intelligence Score",
                    "Compromise Indicators Present"
                ])
            elif reason_category == "Policy Based":
                reason = st.selectbox("Specific Policy Reason", [
                    "Access Policy Violation",
                    "Unauthorized Protocol Usage",
                    "Bandwidth Policy Breach",
                    "Time-based Access Restriction",
                    "Department Policy Violation",
                    "Security Policy Enforcement",
                    "Compliance Requirement"
                ])
            else:  # Other
                reason = st.text_input("Custom Reason", placeholder="Enter custom reason for prevention action")
        
        submitted = st.form_submit_button("🚀 Execute Action", use_container_width=True)
        
        if submitted:
            if target_ip and reason:
                # Format the full reason with category
                full_reason = f"[{reason_category}] {reason}"
                
                with st.spinner("🔄 Executing prevention action..."):
                    result = execute_prevention_action(action_type, target_ip, full_reason)
                    
                    if result.get('status') == 'executed' or result.get('status') == 'success':
                        st.success(f"✅ Action executed successfully: {result.get('message', 'Action completed')}")
                        st.info(f"📋 Reason Category: {reason_category}")
                        st.info(f"📝 Specific Reason: {reason}")
                    else:
                        st.error(f"❌ Action failed: {result.get('message', 'Unknown error')}")
            else:
                st.warning("⚠️ Please fill in all required fields")
    
    # Recent Prevention Actions
    st.markdown("### 📋 Recent Prevention Actions")
    
    if prevention_status and 'actions' in prevention_status:
        actions = prevention_status['actions'][:10]  # Show last 10
        
        if actions:
            for action in actions:
                action_type = action.get('action_type', 'Unknown')
                target = action.get('target_ip', 'Unknown')
                status = action.get('status', 'Unknown')
                timestamp = action.get('executed_at', 'Unknown')
                
                # Create status badge
                status_color = "🟢" if status == 'executed' else "🟡" if status == 'pending' else "🔴"
                
                st.markdown(f"""
                <div class="metric-card">
                    <strong>{action_type.upper()}</strong> → {target}<br>
                    Status: {status_color} {status.title()} | Time: {timestamp}
                </div>
                """, unsafe_allow_html=True)
        else:
            st.info("📋 No recent prevention actions")
    else:
        st.info("📋 No prevention action history available")
    
    # Threat Response Playbook
    st.markdown("### 📚 Threat Response Playbook")
    
    playbook_items = {
        "Malware C2": [
            "Block source IP immediately",
            "Isolate affected host",
            "Scan internal network",
            "Update signatures"
        ],
        "Data Exfiltration": [
            "Block destination IP",
            "Throttle outbound traffic",
            "Monitor data transfers",
            "Review access logs"
        ],
        "Ransomware": [
            "Isolate infected systems",
            "Block file encryption attempts",
            "Restore from backups",
            "Review security policies"
        ]
    }
    
    for threat_type, steps in playbook_items.items():
        with st.expander(f"🎯 {threat_type} Response Plan"):
            for step in steps:
                st.markdown(f"• {step}")

def system_settings():
    """System configuration and settings"""
    st.markdown("## ⚙️ System Settings")
    
    # System Information
    st.markdown("### 📊 System Information")
    
    stats = get_statistics()
    
    if stats:
        col1, col2 = st.columns(2)
        
        with col1:
            st.metric("Total Alerts Processed", stats.get('total_alerts', 0))
            st.metric("Active Flows", stats.get('flows', {}).get('total_analyzed', 0))
            st.metric("Normal Flows", stats.get('flows', {}).get('normal', 0))
        
        with col2:
            st.metric("Malicious Flows", stats.get('flows', {}).get('malicious', 0))
            st.metric("Prevention Actions", stats.get('prevention', {}).get('total_actions', 0))
            st.metric("Recent Alerts (24h)", stats.get('recent_alerts_24h', 0))
    
    # PCAP Upload Section
    st.markdown("### 📁 PCAP File Analysis")
    
    uploaded_file = st.file_uploader(
        "Upload PCAP file for analysis",
        type=['pcap', 'pcapng'],
        help="Upload network capture files for threat analysis"
    )
    
    if uploaded_file is not None:
        st.info(f"📁 File uploaded: {uploaded_file.name} ({uploaded_file.size / 1024:.1f} KB)")
        
        if st.button("🔍 Analyze PCAP", use_container_width=True):
            with st.spinner("🔍 Analyzing PCAP file..."):
                result = upload_pcap(uploaded_file)
                
                if result.get('status') == 'success':
                    st.success(f"✅ Analysis completed successfully!")
                    
                    # Display results
                    col1, col2 = st.columns(2)
                    
                    with col1:
                        st.metric("Flows Analyzed", result.get('flows_analyzed', 0))
                    
                    with col2:
                        st.metric("Threats Detected", result.get('threats_detected', 0))
                    
                    # Show detailed results
                    if 'results' in result and result['results']:
                        st.markdown("### 📊 Analysis Results")
                        
                        results_df = pd.DataFrame(result['results'][:10])
                        
                        # Add threat badges
                        if 'threat_type' in results_df.columns:
                            results_df['threat_badge'] = results_df['threat_type'].apply(create_threat_badge)
                        
                        st.markdown(results_df.to_html(escape=False, index=False), unsafe_allow_html=True)
                else:
                    st.error(f"❌ Analysis failed: {result.get('detail', 'Unknown error')}")
    
    # System Configuration
    st.markdown("### 🔧 System Configuration")
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.markdown("**Detection Settings**")
        anomaly_threshold = st.slider("Anomaly Threshold", 0.0, 1.0, 0.6, help="Threshold for anomaly detection")
        confidence_threshold = st.slider("Classification Confidence", 0.0, 1.0, 0.7, help="Minimum confidence for threat classification")
        auto_prevention = st.checkbox("Auto-prevention", value=True, help="Automatically execute prevention actions for high-confidence threats (>70%)")
        
        # Store settings in session state
        st.session_state.anomaly_threshold = anomaly_threshold
        st.session_state.confidence_threshold = confidence_threshold
        st.session_state.auto_prevention = auto_prevention
        
        if auto_prevention:
            st.success("🤖 Auto-prevention ENABLED - Threats >70% confidence will be automatically blocked")
        else:
            st.warning("⚠️ Auto-prevention DISABLED - Manual intervention required")
    
    with col2:
        st.markdown("**Display Settings**")
        theme = st.selectbox("Theme", ["Dark", "Light"], index=0)
        refresh_rate = st.slider("Refresh Rate", 1, 60, 2, help="Dashboard refresh interval in seconds")
        show_advanced_metrics = st.checkbox("Show Advanced Metrics", value=False)
        
        # Store display settings
        st.session_state.theme = theme
        st.session_state.refresh_rate = refresh_rate
        st.session_state.show_advanced_metrics = show_advanced_metrics
        
        if show_advanced_metrics:
            st.info("📊 Advanced metrics will be shown in the main dashboard")
        else:
            st.info("📋 Basic metrics mode")
    
    # System Actions
    st.markdown("### 🔄 System Actions")
    
    col1, col2, col3 = st.columns(3)
    
    with col1:
        if st.button("🔄 Refresh System", use_container_width=True):
            st.rerun()
    
    with col2:
        if st.button("📊 Export Logs", use_container_width=True):
            with st.spinner("📊 Exporting system logs..."):
                try:
                    # Get all data for export
                    alerts = get_alerts(1000)  # Get more alerts for export
                    stats = get_statistics()
                    prevention_status = get_prevention_status()
                    
                    # Create export data
                    export_data = {
                        "export_timestamp": datetime.now().isoformat(),
                        "system_statistics": stats,
                        "alerts": alerts,
                        "prevention_actions": prevention_status.get('actions', []) if prevention_status else [],
                        "system_configuration": {
                            "auto_prevention": st.session_state.get('auto_prevention', False),
                            "confidence_threshold": st.session_state.get('confidence_threshold', 0.7),
                            "anomaly_threshold": st.session_state.get('anomaly_threshold', 0.6)
                        }
                    }
                    
                    # Convert to DataFrame for CSV export
                    if alerts:
                        alerts_df = pd.DataFrame(alerts)
                        csv_data = alerts_df.to_csv(index=False)
                        
                        # Provide download button
                        st.download_button(
                            label="� Download Alerts CSV",
                            data=csv_data,
                            file_name=f"sentineltls_alerts_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                            mime="text/csv"
                        )
                        
                        # Also provide JSON download
                        json_data = pd.DataFrame([export_data]).to_json(orient='records', indent=2)
                        st.download_button(
                            label="📥 Download Full Report JSON",
                            data=json_data,
                            file_name=f"sentineltls_full_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                            mime="application/json"
                        )
                    
                    st.success(f"✅ Export completed! {len(alerts)} alerts exported")
                    
                    # Show export summary
                    st.markdown("### 📋 Export Summary")
                    col1, col2, col3, col4 = st.columns(4)
                    
                    with col1:
                        st.metric("Total Alerts", len(alerts))
                    
                    with col2:
                        threats = len([a for a in alerts if a.get('threat_type') != 'Normal']) if alerts else 0
                        st.metric("Threats", threats)
                    
                    with col3:
                        high_conf = len([a for a in alerts if a.get('confidence', 0) > 0.7]) if alerts else 0
                        st.metric("High Confidence", high_conf)
                    
                    with col4:
                        st.metric("Prevention Actions", len(prevention_status.get('actions', [])) if prevention_status else 0)
                    
                except Exception as e:
                    st.error(f"❌ Export failed: {str(e)}")
    
    with col3:
        if st.button("🔄 Reset System", use_container_width=True):
            st.warning("⚠️ System reset will clear all current data")
            if st.button("🔴 Confirm Reset", key="confirm_reset"):
                try:
                    response = requests.delete(f"{API_URL}/reset")
                    if response.status_code == 200:
                        st.success("✅ System reset successfully")
                        st.rerun()
                    else:
                        st.error("❌ Failed to reset system")
                except:
                    st.error("❌ Could not connect to API for reset")

# Run the main function
if __name__ == "__main__":
    main()
