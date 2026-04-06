# 🔧 SentinelTLS Complete Setup Instructions

## System Requirements

- **OS:** Windows 10/11, Linux, or macOS
- **Python:** 3.10 or higher
- **RAM:** 4GB minimum (8GB recommended)
- **Disk:** 2GB free space
- **Network:** Internet connection for package installation

---

## Step-by-Step Installation

### Step 1: Verify Python Installation

```bash
python --version
# Should show Python 3.10 or higher
```

If Python is not installed:
- Windows: Download from https://www.python.org/downloads/
- During installation, check "Add Python to PATH"

### Step 2: Navigate to Project Directory

```bash
cd c:\Users\asus\OneDrive\Desktop\SentinelTLS
```

### Step 3: Install Python Dependencies

```bash
pip install -r requirements.txt
```

**Expected output:**
```
Successfully installed fastapi-0.109.0 uvicorn-0.27.0 streamlit-1.30.0 ...
```

**If you get errors:**
```bash
# Upgrade pip first
python -m pip install --upgrade pip

# Then retry
pip install -r requirements.txt
```

### Step 4: Install Wireshark/tshark (for packet capture)

**Windows:**
1. Download Wireshark: https://www.wireshark.org/download.html
2. Run installer
3. **Important:** During installation, check "TShark" component
4. Add to PATH: `C:\Program Files\Wireshark\`

**Verify installation:**
```bash
tshark --version
# Should show: TShark (Wireshark) 4.x.x
```

**Linux:**
```bash
sudo apt-get install tshark
```

**macOS:**
```bash
brew install wireshark
```

### Step 5: Install Ollama (for AI explanations)

**Windows:**
1. Download: https://ollama.ai/download/windows
2. Run installer
3. Open terminal and pull model:

```bash
ollama pull llama3.2
```

**Verify:**
```bash
ollama list
# Should show: llama3.2
```

**Alternative (if Ollama fails):**
- System will use rule-based explanations as fallback
- Or set up Groq API (free tier):
  1. Get API key from https://console.groq.com
  2. Create `.env` file:
     ```
     GROQ_API_KEY=your_api_key_here
     ```

### Step 6: Train ML Models

```bash
python utils/train_models.py
```

**Expected output:**
```
[*] Generating training dataset...
[+] Generated 3200 samples
[*] Training anomaly detector (IsolationForest)...
[+] Anomaly detector trained successfully
[*] Training threat classifier (RandomForest)...
[+] Threat classifier trained | Accuracy: 92.34%
[+] Saved models to models/
```

**This creates:**
- `models/anomaly_detector.pkl`
- `models/threat_classifier.pkl`
- `models/scaler.pkl`
- `data/training_data.csv`

---

## Verification Tests

### Test 1: Check File Structure

```bash
dir /s /b
```

**Should see:**
```
backend/
  api.py
  traffic_parser.py
  feature_extractor.py
  ml_detector.py
  threat_classifier.py
  llm_explainer.py
  prevention_engine.py
frontend/
  dashboard.py
models/
  anomaly_detector.pkl
  threat_classifier.pkl
  scaler.pkl
data/
  training_data.csv
utils/
  config.py
  database.py
  traffic_simulator.py
  train_models.py
requirements.txt
README.md
run_system.py
```

### Test 2: Test API Server

**Terminal 1:**
```bash
python backend/api.py
```

**Expected output:**
```
[*] API Server: http://0.0.0.0:8000
[*] API Docs: http://0.0.0.0:8000/docs
[*] ML Models Loaded: True
[+] Server ready for connections...
```

**Terminal 2 (test API):**
```bash
curl http://localhost:8000/health
```

**Expected response:**
```json
{
  "status": "healthy",
  "components": {
    "ml_detector": true,
    "llm_ollama": true,
    "prevention_engine": true
  }
}
```

**Stop API:** Press `Ctrl+C` in Terminal 1

### Test 3: Test Dashboard

```bash
streamlit run frontend/dashboard.py
```

**Expected output:**
```
You can now view your Streamlit app in your browser.
Local URL: http://localhost:8501
```

**Open browser:** http://localhost:8501

**Should see:**
- SentinelTLS header
- Navigation sidebar
- "API Server is not running" warning (normal if API not started)

**Stop dashboard:** Press `Ctrl+C`

### Test 4: Generate Demo Traffic

```bash
python utils/traffic_simulator.py --mode mixed --duration 30
```

**Expected output:**
```
[*] Generating mixed traffic scenario (30s)...
[*] Generating normal traffic for 21s...
[+] Generated 105 normal packets
[*] Generating malware C2 traffic for 20s...
[+] Generated 8 C2 beacon packets
[+] Saved 250 packets to data/pcaps/mixed_traffic_20241011_143000.pcap
```

**Check file created:**
```bash
dir data\pcaps\
```

---

## Running the Complete System

### Option 1: Automated Launch (Recommended)

```bash
python run_system.py
```

**This will:**
1. Check all dependencies
2. Train models if needed
3. Start API server (port 8000)
4. Start dashboard (port 8501)
5. Open browser automatically

**Expected output:**
```
╔═══════════════════════════════════════════════════════════╗
║         SentinelTLS System Launcher                       ║
╚═══════════════════════════════════════════════════════════╝

[+] All dependencies installed
[+] ML models found
[*] Starting API server...
[+] API server started on http://localhost:8000
[*] Starting dashboard...
[+] Dashboard started on http://localhost:8501

✅ SentinelTLS is now running!

📍 Access Points:
   Dashboard:  http://localhost:8501
   API Server: http://localhost:8000
   API Docs:   http://localhost:8000/docs
```

### Option 2: Manual Launch (3 terminals)

**Terminal 1 - API Server:**
```bash
python backend/api.py
```

**Terminal 2 - Dashboard:**
```bash
streamlit run frontend/dashboard.py
```

**Terminal 3 - Traffic Simulator (optional):**
```bash
python utils/traffic_simulator.py --mode mixed --duration 60
```

---

## First Demo Run

### 1. Start System

```bash
python run_system.py
```

Wait for "SentinelTLS is now running!"

### 2. Open Dashboard

Browser should open automatically to: http://localhost:8501

If not, open manually.

### 3. Generate Demo Traffic

**New terminal:**
```bash
python utils/traffic_simulator.py --mode mixed --duration 60
```

**This creates:** `data/pcaps/mixed_traffic_[timestamp].pcap`

### 4. Analyze Traffic

1. In dashboard, go to **Settings** tab
2. Click **Upload PCAP File**
3. Select the generated PCAP from `data/pcaps/`
4. Click **Analyze PCAP**

**Expected:**
```
✅ Analysis complete!
Flows analyzed: 250
Threats detected: 75
```

### 5. View Results

**Live Monitoring Tab:**
- See all flows in table
- Green = Normal
- Red/Orange = Threats
- Check threat types and confidence scores

**Analytics Tab:**
- Pie chart of threat distribution
- Timeline of detections
- Top malicious IPs

**AI Analyst Tab:**
- Select a threat from dropdown
- Click "Get AI Explanation"
- Read AI-generated analysis

**Prevention Actions Tab:**
- See auto-blocked IPs
- View prevention statistics
- Execute manual actions

---

## Troubleshooting Guide

### Problem: "ModuleNotFoundError: No module named 'fastapi'"

**Solution:**
```bash
pip install -r requirements.txt
```

### Problem: "Port 8000 is already in use"

**Solution:**
```bash
# Windows - find and kill process
netstat -ano | findstr :8000
taskkill /PID [PID_NUMBER] /F

# Or change port in utils/config.py
API_PORT = 8001
```

### Problem: "tshark not found"

**Solution:**
1. Install Wireshark (includes tshark)
2. Add to PATH:
   - Windows: `C:\Program Files\Wireshark\`
   - Restart terminal

**Verify:**
```bash
tshark --version
```

### Problem: "Ollama connection refused"

**Solution:**
```bash
# Check if Ollama is running
ollama list

# If not, start Ollama service
# Windows: Should start automatically
# Linux: ollama serve

# Pull model if missing
ollama pull llama3.2
```

**Alternative:** System will use rule-based explanations if Ollama unavailable

### Problem: "No flows extracted from PCAP"

**Possible causes:**
1. PCAP file is empty
2. PCAP has no IP traffic
3. File is corrupted

**Solution:**
```bash
# Generate new demo PCAP
python utils/traffic_simulator.py --mode mixed --duration 30

# Or use pre-generated sample
# (if you have one in data/pcaps/)
```

### Problem: "Dashboard shows 'API Server is not running'"

**Solution:**
1. Make sure API is started first
2. Check API health:
   ```bash
   curl http://localhost:8000/health
   ```
3. If API is running but dashboard can't connect:
   - Check firewall settings
   - Try http://127.0.0.1:8000 instead

### Problem: "ML models not found"

**Solution:**
```bash
python utils/train_models.py
```

Wait for training to complete (~2 minutes)

### Problem: "Permission denied" when capturing live traffic

**Solution:**
- Windows: Run terminal as Administrator
- Linux: Use sudo or add user to wireshark group
  ```bash
  sudo usermod -a -G wireshark $USER
  ```

### Problem: "Streamlit command not found"

**Solution:**
```bash
# Install streamlit
pip install streamlit

# Or use python -m
python -m streamlit run frontend/dashboard.py
```

---

## Performance Optimization

### For Faster Analysis

1. **Reduce PCAP size:**
   ```bash
   python utils/traffic_simulator.py --duration 30  # Instead of 120
   ```

2. **Limit flow processing:**
   - Edit `utils/config.py`:
     ```python
     MIN_PACKETS_PER_FLOW = 10  # Increase to filter small flows
     ```

3. **Disable auto-refresh:**
   - In dashboard, comment out:
     ```python
     # st_autorefresh(interval=2000, key="dashboard_refresh")
     ```

### For Better Detection

1. **Retrain with more data:**
   - Edit `utils/train_models.py`:
     ```python
     normal = self.generate_normal_traffic(n_samples=5000)  # Increase
     ```

2. **Adjust thresholds:**
   - Edit `utils/config.py`:
     ```python
     ANOMALY_THRESHOLD = 0.5  # Lower = more sensitive
     CLASSIFICATION_THRESHOLD = 0.6  # Lower = more alerts
     ```

---

## Backup Plans

### If Ollama Doesn't Work

**Option 1: Use Groq API (free)**
1. Sign up: https://console.groq.com
2. Get API key
3. Create `.env` file:
   ```
   GROQ_API_KEY=your_key_here
   ```
4. Edit `utils/config.py`:
   ```python
   LLM_PROVIDER = "groq"
   ```

**Option 2: Use rule-based explanations**
- System automatically falls back
- No setup needed
- Less detailed but still functional

### If Live Capture Doesn't Work

**Use PCAP files only:**
1. Generate demo PCAPs:
   ```bash
   python utils/traffic_simulator.py --mode mixed
   ```
2. Upload via dashboard
3. Skip live capture feature

### If Dashboard Won't Start

**Use API directly:**
```bash
# Get alerts
curl http://localhost:8000/alerts

# Analyze PCAP
curl -X POST http://localhost:8000/analyze/pcap \
  -F "file=@data/pcaps/mixed_traffic.pcap"

# View API docs
# Open: http://localhost:8000/docs
```

---

## Next Steps

### For Hackathon Demo

1. **Practice demo flow:**
   - Run through QUICKSTART.md demo script
   - Time yourself (should be < 3 minutes)
   - Prepare for Q&A

2. **Prepare backup:**
   - Record demo video
   - Take screenshots
   - Export sample alerts

3. **Test on presentation laptop:**
   - Install everything fresh
   - Verify all components work
   - Have offline copy ready

### For Development

1. **Add more features:**
   - Real firewall integration
   - More threat types
   - Better visualizations

2. **Improve ML models:**
   - Collect real PCAP data
   - Retrain with larger dataset
   - Tune hyperparameters

3. **Deploy to production:**
   - Add authentication
   - Set up database
   - Containerize with Docker

---

## Support Resources

**Documentation:**
- `README.md` - Full project overview
- `QUICKSTART.md` - Fast setup guide
- `HACKATHON_GUIDE.md` - Presentation tips
- API Docs: http://localhost:8000/docs

**Testing:**
- `utils/traffic_simulator.py` - Generate test data
- `utils/train_models.py` - Retrain ML models
- `backend/api.py` - API endpoints

**Configuration:**
- `utils/config.py` - All settings
- `requirements.txt` - Dependencies
- `.env` - API keys (create if needed)

---

## Success Checklist

Before hackathon presentation:

- [ ] All dependencies installed
- [ ] ML models trained
- [ ] API server starts without errors
- [ ] Dashboard loads correctly
- [ ] Can generate demo traffic
- [ ] Can analyze PCAP files
- [ ] Threats are detected correctly
- [ ] AI explanations work (or fallback ready)
- [ ] Prevention actions execute
- [ ] Demo script practiced
- [ ] Backup plan prepared

---

**You're all set! 🚀 Good luck with your hackathon!**
