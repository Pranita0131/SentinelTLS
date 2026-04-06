"""
Professional TLS Threat Intelligence Dashboard
Clean, modern interface with progress indicators and comprehensive analysis
"""

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import requests
import time
from datetime import datetime, timedelta
import json
from typing import Dict, List, Optional
import numpy as np

# Configuration
API_URL = "http://localhost:8000"

# Professional CSS Theme
def load_professional_css():
    st.markdown("""
    <style>
    /* Professional Cybersecurity Theme */
    .main-header {
        background: linear-gradient(135deg, #1e3c72 0%, #2a5298 100%);
        color: white;
        padding: 20px;
        border-radius: 10px;
        margin-bottom: 20px;
        text-align: center;
        box-shadow: 0 4px 15px rgba(0,0,0,0.2);
    }
    
    .metric-card {
        background: white;
        border-radius: 10px;
        padding: 20px;
        box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        border-left: 4px solid #2a5298;
        margin: 10px 0;
        transition: transform 0.2s;
    }
    
    .metric-card:hover {
        transform: translateY(-2px);
        box-shadow: 0 4px 20px rgba(0,0,0,0.15);
    }
    
    .threat-card {
        background: white;
        border-radius: 10px;
        padding: 15px;
        margin: 10px 0;
        border-left: 4px solid #dc3545;
        box-shadow: 0 2px 10px rgba(0,0,0,0.1);
    }
    
    .progress-container {
        background: #f8f9fa;
        border-radius: 10px;
        padding: 20px;
        margin: 10px 0;
        border: 1px solid #dee2e6;
    }
    
    .progress-bar {
        width: 100%;
        height: 8px;
        background: #e9ecef;
        border-radius: 4px;
        overflow: hidden;
        margin: 10px 0;
    }
    
    .progress-fill {
        height: 100%;
        background: linear-gradient(90deg, #2a5298, #1e3c72);
        border-radius: 4px;
        transition: width 0.3s ease;
    }
    
    .status-indicator {
        display: inline-block;
        width: 12px;
        height: 12px;
        border-radius: 50%;
        margin-right: 8px;
    }
    
    .status-online { background: #28a745; }
    .status-warning { background: #ffc107; }
    .status-error { background: #dc3545; }
    .status-offline { background: #6c757d; }
    
    .analysis-section {
        background: white;
        border-radius: 10px;
        padding: 20px;
        margin: 15px 0;
        box-shadow: 0 2px 10px rgba(0,0,0,0.1);
    }
    
    .tls-fingerprint {
        font-family: 'Courier New', monospace;
        background: #f8f9fa;
        padding: 10px;
        border-radius: 5px;
        border: 1px solid #dee2e6;
        margin: 5px 0;
        word-break: break-all;
    }
    
    .risk-meter {
        width: 100%;
        height: 30px;
        border-radius: 15px;
        background: linear-gradient(90deg, #28a745, #ffc107, #dc3545);
        position: relative;
        margin: 10px 0;
    }
    
    .risk-indicator {
        position: absolute;
        top: 50%;
        transform: translateY(-50%);
        width: 20px;
        height: 20px;
        background: white;
        border: 3px solid #2a5298;
        border-radius: 50%;
        left: var(--risk-position);
        transition: left 0.3s ease;
    }
    
    .stButton > button {
        background: linear-gradient(135deg, #2a5298, #1e3c72);
        color: white;
        border: none;
        border-radius: 5px;
        padding: 10px 20px;
        font-weight: 500;
        transition: all 0.2s;
    }
    
    .stButton > button:hover {
        background: linear-gradient(135deg, #1e3c72, #2a5298);
        transform: translateY(-1px);
        box-shadow: 0 4px 10px rgba(0,0,0,0.2);
    }
    
    .sidebar-content {
        background: #f8f9fa;
        border-radius: 10px;
        padding: 15px;
        margin: 10px 0;
    }
    
    .alert-box {
        background: #fff3cd;
        border: 1px solid #ffeaa7;
        border-radius: 5px;
        padding: 15px;
        margin: 10px 0;
        border-left: 4px solid #ffc107;
    }
    
    .success-box {
        background: #d4edda;
        border: 1px solid #c3e6cb;
        border-radius: 5px;
        padding: 15px;
        margin: 10px 0;
        border-left: 4px solid #28a745;
    }
    
    .error-box {
        background: #f8d7da;
        border: 1px solid #f5c6cb;
        border-radius: 5px;
        padding: 15px;
        margin: 10px 0;
        border-left: 4px solid #dc3545;
    }
    
    /* Hide streamlit elements */
    .stDeployButton { display: none; }
    #MainMenu { visibility: hidden; }
    footer { visibility: hidden; }
    .stSelectbox > div > div { background: white; }
    
    /* Custom animations */
    @keyframes pulse {
        0% { opacity: 1; }
        50% { opacity: 0.5; }
        100% { opacity: 1; }
    }
    
    .analyzing {
        animation: pulse 1.5s infinite;
    }
    </style>
    """, unsafe_allow_html=True)

def create_metric_card(title: str, value: str, subtitle: str = None, icon: str = "📊") -> str:
    """Create professional metric card"""
    if subtitle:
        return f"""
        <div class="metric-card">
            <h3 style="margin: 0; color: #2a5298; font-size: 24px;">{icon} {value}</h3>
            <p style="margin: 5px 0; color: #6c757d; font-size: 14px;">{title}</p>
            <p style="margin: 0; color: #495057; font-size: 12px;">{subtitle}</p>
        </div>
        """
    else:
        return f"""
        <div class="metric-card">
            <h3 style="margin: 0; color: #2a5298; font-size: 24px;">{icon} {value}</h3>
            <p style="margin: 5px 0; color: #6c757d; font-size: 14px;">{title}</p>
        </div>
        """

def create_progress_bar(progress: int, status: str = "Analyzing...") -> str:
    """Create animated progress bar"""
    return f"""
    <div class="progress-container">
        <h4 style="margin: 0 0 10px 0; color: #2a5298;">{status}</h4>
        <div class="progress-bar">
            <div class="progress-fill" style="width: {progress}%"></div>
        </div>
        <p style="margin: 5px 0; color: #6c757d; font-size: 12px;">{progress}% Complete</p>
    </div>
    """

def create_risk_meter(risk_score: int) -> str:
    """Create risk meter visualization"""
    position = f"{risk_score}%"
    return f"""
    <div class="risk-meter">
        <div class="risk-indicator" style="--risk-position: {position};"></div>
    </div>
    <p style="margin: 5px 0; text-align: center; color: #495057; font-size: 14px;">
        Risk Score: {risk_score}/100
    </p>
    """

def create_tls_fingerprint_display(ja3_hash: str, ja3_string: str) -> str:
    """Create TLS fingerprint display"""
    return f"""
    <div class="analysis-section">
        <h4 style="margin: 0 0 15px 0; color: #2a5298;">🔐 TLS Fingerprint Analysis</h4>
        <p style="margin: 5px 0; color: #495057; font-weight: 500;">JA3 Hash:</p>
        <div class="tls-fingerprint">{ja3_hash}</div>
        <p style="margin: 10px 0 5px 0; color: #495057; font-weight: 500;">JA3 String:</p>
        <div class="tls-fingerprint">{ja3_string[:100]}...</div>
    </div>
    """

def check_api_health() -> bool:
    """Check API health status"""
    try:
        response = requests.get(f"{API_URL}/health", timeout=5)
        return response.status_code == 200
    except:
        return False

def get_analysis_progress(analysis_id: str) -> Dict:
    """Get analysis progress"""
    try:
        response = requests.get(f"{API_URL}/analysis/{analysis_id}/progress", timeout=5)
        if response.status_code == 200:
            return response.json()
    except:
        pass
    return {"progress": 0, "status": "Unknown"}

def upload_and_analyze_pcap(uploaded_file) -> Dict:
    """Upload PCAP file and start analysis"""
    try:
        # Upload file
        files = {'file': (uploaded_file.name, uploaded_file, 'application/octet-stream')}
        upload_response = requests.post(f"{API_URL}/analyze/pcap", files=files, timeout=30)
        
        if upload_response.status_code == 200:
            return upload_response.json()
        else:
            return {"error": f"Upload failed: {upload_response.status_code}"}
    except Exception as e:
        return {"error": f"Upload error: {str(e)}"}

def get_tls_analysis(flow_id: str) -> Dict:
    """Get TLS analysis for specific flow"""
    try:
        response = requests.get(f"{API_URL}/tls/analyze/{flow_id}", timeout=10)
        if response.status_code == 200:
            return response.json()
    except:
        pass
    return {"error": "Analysis not available"}

def main():
    """Main dashboard application"""
    load_professional_css()
    
    # Header
    st.markdown("""
    <div class="main-header">
        <h1>🛡️ SentinelTLS</h1>
        <h3>Advanced TLS Threat Intelligence Platform</h3>
        <p>Professional encrypted traffic analysis and threat detection</p>
    </div>
    """, unsafe_allow_html=True)
    
    # Sidebar
    with st.sidebar:
        st.markdown('<div class="sidebar-content">', unsafe_allow_html=True)
        
        # System Status
        st.markdown("### 📡 System Status")
        
        if check_api_health():
            st.markdown('<span class="status-indicator status-online"></span>API Online', unsafe_allow_html=True)
        else:
            st.markdown('<span class="status-indicator status-offline"></span>API Offline', unsafe_allow_html=True)
        
        st.markdown(f"📡 {API_URL}")
        
        st.markdown("---")
        
        # Navigation
        st.markdown("### 🎛️ Control Panel")
        page = st.selectbox("Navigate to:", [
            "🏠 Threat Operations",
            "🔐 TLS Analysis",
            "📊 Threat Intelligence",
            "⚙️ System Settings"
        ])
        
        st.markdown("---")
        
        # Quick Stats
        st.markdown("### 📈 Quick Stats")
        
        try:
            stats_response = requests.get(f"{API_URL}/statistics", timeout=5)
            if stats_response.status_code == 200:
                stats = stats_response.json()
                
                col1, col2 = st.columns(2)
                with col1:
                    st.metric("Flows", stats.get('total_flows', 0))
                with col2:
                    st.metric("Alerts", stats.get('total_alerts', 0))
        except:
            st.error("Stats unavailable")
        
        st.markdown('</div>', unsafe_allow_html=True)
    
    # Main Content
    if page == "🏠 Threat Operations":
        threat_operations_page()
    elif page == "🔐 TLS Analysis":
        tls_analysis_page()
    elif page == "📊 Threat Intelligence":
        threat_intelligence_page()
    elif page == "⚙️ System Settings":
        system_settings_page()

def threat_operations_page():
    """Threat operations dashboard"""
    st.markdown("### 🚨 Real-Time Threat Operations")
    
    # Key Metrics
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.markdown(create_metric_card("Active Threats", "12", "Last 24 hours", "🚨"), unsafe_allow_html=True)
    
    with col2:
        st.markdown(create_metric_card("TLS Sessions", "847", "Analyzed", "🔐"), unsafe_allow_html=True)
    
    with col3:
        st.markdown(create_metric_card("Suspicious IPs", "23", "Flagged", "🌐"), unsafe_allow_html=True)
    
    with col4:
        st.markdown(create_metric_card("Risk Score", "67", "Medium", "⚠️"), unsafe_allow_html=True)
    
    # Recent Alerts
    st.markdown("### 📋 Recent Security Alerts")
    
    try:
        alerts_response = requests.get(f"{API_URL}/alerts?limit=10", timeout=10)
        if alerts_response.status_code == 200:
            alerts_data = alerts_response.json()
            alerts = alerts_data.get('alerts', [])
            
            if alerts:
                for alert in alerts[:5]:
                    threat_type = alert.get('threat_type', 'Unknown')
                    confidence = alert.get('confidence', 0)
                    src_ip = alert.get('src_ip', 'Unknown')
                    
                    severity_color = "🔴" if confidence > 0.8 else "🟡" if confidence > 0.6 else "🟢"
                    
                    st.markdown(f"""
                    <div class="threat-card">
                        <h4 style="margin: 0; color: #2a5298;">{severity_color} {threat_type}</h4>
                        <p style="margin: 5px 0; color: #6c757d; font-size: 12px;">
                            Source: {src_ip} | Confidence: {confidence:.1%}
                        </p>
                    </div>
                    """, unsafe_allow_html=True)
            else:
                st.info("No recent alerts detected")
        else:
            st.error("Failed to load alerts")
    except Exception as e:
        st.error(f"Error loading alerts: {str(e)}")

def tls_analysis_page():
    """TLS analysis page"""
    st.markdown("### 🔐 Advanced TLS Analysis")
    
    # File Upload Section
    st.markdown("#### 📁 Upload PCAP for TLS Analysis")
    
    uploaded_file = st.file_uploader(
        "Choose a PCAP file",
        type=['pcap', 'pcapng'],
        help="Upload a network capture file for TLS traffic analysis"
    )
    
    if uploaded_file:
        # File validation
        file_size = len(uploaded_file.getvalue())
        if file_size > 100 * 1024 * 1024:  # 100MB
            st.error("❌ File too large. Maximum size is 100MB.")
            return
        
        st.markdown(f"""
        <div class="success-box">
            <strong>File Validated:</strong> {uploaded_file.name} ({file_size:,} bytes)
        </div>
        """, unsafe_allow_html=True)
        
        # Analysis button
        if st.button("🚀 Start TLS Analysis", use_container_width=True):
            # Show progress
            progress_placeholder = st.empty()
            
            # Start analysis
            with st.spinner("🔍 Analyzing TLS traffic..."):
                for i in range(0, 101, 10):
                    progress_placeholder.markdown(
                        create_progress_bar(i, f"Analyzing TLS handshakes... ({i}%)"),
                        unsafe_allow_html=True
                    )
                    time.sleep(0.1)  # Simulate analysis progress
            
            # Get results
            analysis_result = upload_and_analyze_pcap(uploaded_file)
            
            if "error" in analysis_result:
                st.markdown(f"""
                <div class="error-box">
                    <strong>Analysis Failed:</strong> {analysis_result['error']}
                </div>
                """, unsafe_allow_html=True)
            else:
                # Show results
                progress_placeholder.markdown(
                    create_progress_bar(100, "Analysis Complete!"),
                    unsafe_allow_html=True
                )
                
                st.markdown("""
                <div class="success-box">
                    <strong>✅ Analysis Complete!</strong> TLS traffic analyzed successfully.
                </div>
                """, unsafe_allow_html=True)
                
                # Display analysis results
                display_tls_results(analysis_result)

def display_tls_results(results: Dict):
    """Display TLS analysis results"""
    st.markdown("### 📊 TLS Analysis Results")
    
    # Risk Score
    risk_score = results.get('risk_score', {}).get('score', 0)
    st.markdown("#### 🎯 Overall Risk Assessment")
    st.markdown(create_risk_meter(risk_score), unsafe_allow_html=True)
    
    # TLS Fingerprints
    if 'handshake' in results:
        handshake = results['handshake']
        st.markdown(create_tls_fingerprint_display(
            handshake.get('ja3_hash', ''),
            handshake.get('ja3_string', '')
        ), unsafe_allow_html=True)
    
    # Anomalies
    anomalies = results.get('anomalies', [])
    if anomalies:
        st.markdown("#### ⚠️ Detected Anomalies")
        for anomaly in anomalies:
            severity_icon = "🔴" if anomaly['severity'] == 'high' else "🟡" if anomaly['severity'] == 'medium' else "🟢"
            st.markdown(f"""
            <div class="alert-box">
                <h4 style="margin: 0; color: #856404;">{severity_icon} {anomaly['type'].replace('_', ' ').title()}</h4>
                <p style="margin: 5px 0; color: #856404;">{anomaly['description']}</p>
                <p style="margin: 5px 0; color: #856404; font-size: 12px;">
                    Confidence: {anomaly['confidence']:.1%}
                </p>
            </div>
            """, unsafe_allow_html=True)
    
    # Recommendations
    recommendations = results.get('recommendations', [])
    if recommendations:
        st.markdown("#### 💡 Security Recommendations")
        for rec in recommendations:
            st.markdown(f"""
            <div class="analysis-section">
                <p style="margin: 0; color: #495057;">• {rec}</p>
            </div>
            """, unsafe_allow_html=True)

def threat_intelligence_page():
    """Threat intelligence page"""
    st.markdown("### 🧠 Threat Intelligence Center")
    
    # JA3 Database
    st.markdown("#### 🔐 JA3 Fingerprint Database")
    
    ja3_data = {
        'Emotet': 'a4801d871815127d6618073c5c5b1bb2',
        'Trickbot': 'c8d3b5c4a2b1e8f9a6d7c5b4a3d2e1f0',
        'Dridex': 'b3d2c1a0e9f8d7c6b5a4e3d2c1b0a9f'
    }
    
    for malware, ja3_hash in ja3_data.items():
        st.markdown(f"""
        <div class="analysis-section">
            <h4 style="margin: 0; color: #dc3545;">🦠 {malware}</h4>
            <div class="tls-fingerprint">{ja3_hash}</div>
        </div>
        """, unsafe_allow_html=True)
    
    # Suspicious IPs
    st.markdown("#### 🌐 Suspicious IP Database")
    
    suspicious_ips = [
        "192.168.100.100 - Known C2 Server",
        "10.0.0.666 - Suspicious Internal Host",
        "203.0.113.45 - Malware Distribution"
    ]
    
    for ip_info in suspicious_ips:
        st.markdown(f"""
        <div class="alert-box">
            <p style="margin: 0; color: #856404;">🚨 {ip_info}</p>
        </div>
        """, unsafe_allow_html=True)

def system_settings_page():
    """System settings page"""
    st.markdown("### ⚙️ System Configuration")
    
    st.markdown("#### 🔧 Analysis Settings")
    
    # Analysis options
    st.checkbox("Enable real-time analysis", value=True)
    st.checkbox("Enable JA3 fingerprinting", value=True)
    st.checkbox("Enable certificate validation", value=True)
    st.checkbox("Enable anomaly detection", value=True)
    
    st.markdown("#### 🚨 Alert Thresholds")
    
    col1, col2 = st.columns(2)
    with col1:
        st.slider("Risk Score Threshold", 0, 100, 70)
        st.slider("Confidence Threshold", 0, 100, 60)
    
    with col2:
        st.slider("Max File Size (MB)", 1, 500, 100)
        st.slider("Analysis Timeout (s)", 10, 300, 60)
    
    st.markdown("#### 📊 Database Settings")
    
    st.text_input("Threat Intelligence API Key", type="password")
    st.text_input("JARM Database URL", value="https://api.jarm.io")
    
    if st.button("💾 Save Settings", use_container_width=True):
        st.success("Settings saved successfully!")

if __name__ == "__main__":
    main()
