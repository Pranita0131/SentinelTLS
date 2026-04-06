# 🤖 OLLAMA SETUP GUIDE FOR SENTINELTLS

## What is Ollama?
Ollama allows you to run AI models locally to generate threat explanations in plain English.

---

## 📥 STEP 1: INSTALL OLLAMA

### Download and Install:
1. Go to: https://ollama.com/download
2. Download **Ollama for Windows**
3. Run the installer
4. Follow installation wizard

**OR** use command line:
```powershell
# Download installer
Invoke-WebRequest -Uri "https://ollama.com/download/OllamaSetup.exe" -OutFile "$env:TEMP\OllamaSetup.exe"

# Run installer
Start-Process "$env:TEMP\OllamaSetup.exe" -Wait
```

---

## 🚀 STEP 2: START OLLAMA SERVICE

### Check if Ollama is running:
```powershell
ollama --version
```

**Expected Output:** `ollama version 0.x.x`

### Start Ollama (if not running):
```powershell
ollama serve
```

**Leave this terminal open!** Ollama runs as a background service.

---

## 📦 STEP 3: DOWNLOAD AI MODEL

### Download Llama 3.2 (recommended, ~2GB):
```powershell
ollama pull llama3.2
```

**This will take 5-10 minutes depending on your internet speed.**

### Alternative smaller model (faster, ~1.5GB):
```powershell
ollama pull llama3.2:1b
```

---

## ✅ STEP 4: TEST OLLAMA

### Test if Ollama is working:
```powershell
ollama run llama3.2 "Explain what is a DDoS attack in one sentence"
```

**Expected Output:** A one-sentence explanation about DDoS attacks.

### Test API endpoint:
```powershell
curl http://localhost:11434/api/tags
```

**Expected Output:** JSON list of installed models.

---

## 🔗 STEP 5: INTEGRATE WITH SENTINELTLS

Ollama is already integrated! Just make sure it's running:

### Check Ollama status from SentinelTLS:
```powershell
cd c:\Users\asus\OneDrive\Desktop\SentinelTLS
python -c "import requests; r = requests.get('http://localhost:11434/api/tags'); print('Ollama Status:', 'Running' if r.status_code == 200 else 'Not Running')"
```

---

## 🎯 HOW IT WORKS IN SENTINELTLS

Once Ollama is running:

1. **Dashboard shows:** ✅ llm_ollama: Active
2. **AI Analyst tab** will have "Get AI Explanation" buttons
3. **Click button** → Ollama generates human-readable threat explanation
4. **Example output:**
   ```
   This traffic pattern indicates data exfiltration. The high upload/download 
   ratio (15:1) and large burst of 500+ packets suggest unauthorized data 
   transfer to an external server. Recommended action: Block source IP and 
   investigate the compromised host for malware.
   ```

---

## ⚙️ CONFIGURATION (Optional)

### Change AI model:
Edit `utils/config.py`:
```python
OLLAMA_MODEL = "llama3.2"  # Change to "llama3.2:1b" for faster responses
```

### Change Ollama host (if running on different machine):
```python
OLLAMA_HOST = "http://localhost:11434"  # Change to remote IP if needed
```

---

## 🔧 TROUBLESHOOTING

### Problem: "ollama: command not found"
**Solution:**
- Restart PowerShell after installation
- Or add to PATH: `C:\Users\<YourUser>\AppData\Local\Programs\Ollama`

### Problem: "Connection refused to localhost:11434"
**Solution:**
```powershell
# Start Ollama service
ollama serve
```

### Problem: Model download is slow
**Solution:**
- Use smaller model: `ollama pull llama3.2:1b`
- Or skip Ollama (system works without it!)

### Problem: "Model not found"
**Solution:**
```powershell
# List installed models
ollama list

# Pull the model
ollama pull llama3.2
```

---

## 📊 SYSTEM REQUIREMENTS

**Minimum:**
- RAM: 8GB
- Disk: 5GB free space
- Internet: For initial model download

**Recommended:**
- RAM: 16GB
- GPU: NVIDIA (optional, for faster inference)
- Disk: 10GB free space

---

## ⚡ QUICK START (All Commands)

```powershell
# 1. Install Ollama (one-time)
# Download from https://ollama.com/download and install

# 2. Start Ollama
ollama serve

# 3. Download model (one-time, ~2GB)
ollama pull llama3.2

# 4. Test
ollama run llama3.2 "Hello"

# 5. Start SentinelTLS (in new terminal)
cd c:\Users\asus\OneDrive\Desktop\SentinelTLS
python backend\api.py
```

---

## 🎉 BENEFITS OF USING OLLAMA

✅ **Local AI** - No API keys, no cloud dependency  
✅ **Privacy** - All data stays on your machine  
✅ **Free** - No usage limits or costs  
✅ **Fast** - Responses in 2-5 seconds  
✅ **Smart Explanations** - Human-readable threat analysis  

---

## 🚫 OPTIONAL: SKIP OLLAMA

**SentinelTLS works perfectly without Ollama!**

If you don't want to install Ollama:
- System will show: ❌ llm_ollama: Inactive
- All other features work normally
- You just won't get AI-generated explanations
- Threat details are still shown in the dashboard

---

## 📞 QUICK REFERENCE

**Start Ollama:**
```powershell
ollama serve
```

**Test Ollama:**
```powershell
curl http://localhost:11434/api/tags
```

**Check from Python:**
```powershell
python -c "import requests; print(requests.get('http://localhost:11434/api/tags').status_code)"
```

**Expected:** `200` (means Ollama is running)

---

**END OF GUIDE**
