"""
LLM-powered threat explanation system
Uses Ollama (local) or Groq API for generating human-readable explanations
"""

import requests
import json
from typing import Dict, Optional
from utils.config import (
    LLM_PROVIDER, OLLAMA_MODEL, OLLAMA_HOST,
    GROQ_API_KEY, GROQ_MODEL
)


class LLMExplainer:
    """Generate AI-powered explanations for detected threats"""
    
    def __init__(self, provider: str = LLM_PROVIDER):
        self.provider = provider
        self.ollama_host = OLLAMA_HOST
        self.ollama_model = OLLAMA_MODEL
        self.groq_api_key = GROQ_API_KEY
        self.groq_model = GROQ_MODEL
    
    def explain_threat(self, alert: Dict) -> str:
        """
        Generate human-readable explanation for a threat
        
        Args:
            alert: Alert dictionary with threat details
            
        Returns:
            Explanation string
        """
        # Create prompt
        prompt = self._create_explanation_prompt(alert)
        
        # Generate explanation
        if self.provider == "ollama":
            explanation = self._explain_with_ollama(prompt)
        elif self.provider == "groq":
            explanation = self._explain_with_groq(prompt)
        else:
            explanation = self._fallback_explanation(alert)
        
        return explanation
    
    def _create_explanation_prompt(self, alert: Dict) -> str:
        """Create prompt for LLM"""
        flow_meta = alert.get('flow_metadata', {})
        indicators = alert.get('indicators', [])
        
        prompt = f"""You are a cybersecurity analyst. Explain this network threat detection in 2-3 sentences for a SOC team.

Threat Type: {alert['threat_type']}
Confidence: {alert['confidence']:.1%}
Risk Level: {alert['risk_level']}

Flow Details:
- Source: {alert['src_ip']}:{alert.get('src_port', 'N/A')}
- Destination: {alert['dst_ip']}:{alert.get('dst_port', 'N/A')}
- Duration: {flow_meta.get('duration', 0):.2f} seconds
- Packets: {flow_meta.get('packet_count', 0)}
- Average Packet Size: {flow_meta.get('avg_pkt_size', 0):.0f} bytes
- Upload/Download Ratio: {flow_meta.get('upload_download_ratio', 0):.2f}

Detected Indicators:
{chr(10).join(f'- {ind}' for ind in indicators)}

Provide a concise explanation of why this is suspicious and what action should be taken."""
        
        return prompt
    
    def _explain_with_ollama(self, prompt: str) -> str:
        """Generate explanation using Ollama (local LLM)"""
        try:
            url = f"{self.ollama_host}/api/generate"
            
            payload = {
                "model": self.ollama_model,
                "prompt": prompt,
                "stream": False,
                "options": {
                    "temperature": 0.3,
                    "top_p": 0.9,
                    "max_tokens": 200
                }
            }
            
            response = requests.post(url, json=payload, timeout=30)
            
            if response.status_code == 200:
                result = response.json()
                return result.get('response', '').strip()
            else:
                print(f"[!] Ollama API error: {response.status_code}")
                return self._fallback_explanation_from_prompt(prompt)
                
        except requests.exceptions.ConnectionError:
            print("[!] Ollama not running. Start with: ollama serve")
            return self._fallback_explanation_from_prompt(prompt)
        except Exception as e:
            print(f"[!] Ollama error: {e}")
            return self._fallback_explanation_from_prompt(prompt)
    
    def _explain_with_groq(self, prompt: str) -> str:
        """Generate explanation using Groq API"""
        try:
            if not self.groq_api_key:
                print("[!] Groq API key not set")
                return self._fallback_explanation_from_prompt(prompt)
            
            url = "https://api.groq.com/openai/v1/chat/completions"
            
            headers = {
                "Authorization": f"Bearer {self.groq_api_key}",
                "Content-Type": "application/json"
            }
            
            payload = {
                "model": self.groq_model,
                "messages": [
                    {"role": "system", "content": "You are a cybersecurity analyst providing concise threat explanations."},
                    {"role": "user", "content": prompt}
                ],
                "temperature": 0.3,
                "max_tokens": 200
            }
            
            response = requests.post(url, headers=headers, json=payload, timeout=30)
            
            if response.status_code == 200:
                result = response.json()
                return result['choices'][0]['message']['content'].strip()
            else:
                print(f"[!] Groq API error: {response.status_code}")
                return self._fallback_explanation_from_prompt(prompt)
                
        except Exception as e:
            print(f"[!] Groq error: {e}")
            return self._fallback_explanation_from_prompt(prompt)
    
    def _fallback_explanation(self, alert: Dict) -> str:
        """Generate rule-based explanation when LLM is unavailable"""
        threat_type = alert['threat_type']
        confidence = alert['confidence']
        risk_level = alert['risk_level']
        flow_meta = alert.get('flow_metadata', {})
        
        explanations = {
            "Malware C2": f"This flow exhibits characteristics of malware command-and-control communication. "
                         f"Regular beaconing pattern with {flow_meta.get('packet_count', 0)} packets over "
                         f"{flow_meta.get('duration', 0):.1f} seconds suggests automated C2 callbacks. "
                         f"Recommend immediate host isolation and malware scan.",
            
            "Data Exfiltration": f"Detected potential data exfiltration with upload/download ratio of "
                                f"{flow_meta.get('upload_download_ratio', 0):.2f}. "
                                f"Large outbound data transfer ({flow_meta.get('total_bytes', 0)} bytes) "
                                f"to external IP {alert['dst_ip']} is suspicious. "
                                f"Investigate source host and block destination if unauthorized.",
            
            "Ransomware": f"Traffic pattern consistent with ransomware activity. "
                         f"Rapid burst of {flow_meta.get('packet_count', 0)} packets in "
                         f"{flow_meta.get('duration', 0):.1f} seconds suggests encryption key exchange. "
                         f"Immediately isolate affected host and check for file encryption.",
            
            "Unknown Anomaly": f"Statistical anomaly detected in network flow. "
                              f"Traffic pattern deviates significantly from normal baseline. "
                              f"Monitor closely and investigate source {alert['src_ip']} for suspicious activity.",
            
            "Normal": "Traffic appears normal with no significant anomalies detected."
        }
        
        base_explanation = explanations.get(threat_type, "Threat detected. Further investigation required.")
        
        return f"{base_explanation} (Confidence: {confidence:.1%}, Risk: {risk_level})"
    
    def _fallback_explanation_from_prompt(self, prompt: str) -> str:
        """Extract key info from prompt for fallback explanation"""
        # Simple extraction from prompt
        lines = prompt.split('\n')
        threat_type = "Unknown"
        confidence = "0%"
        
        for line in lines:
            if "Threat Type:" in line:
                threat_type = line.split(':')[1].strip()
            elif "Confidence:" in line:
                confidence = line.split(':')[1].strip()
        
        return f"Detected {threat_type} with {confidence} confidence. LLM explanation unavailable - using rule-based analysis."
    
    def generate_mitigation_steps(self, alert: Dict) -> list:
        """Generate step-by-step mitigation recommendations"""
        threat_type = alert['threat_type']
        confidence = alert['confidence']
        
        steps = []
        
        # Common first steps
        steps.append("1. Verify alert accuracy by reviewing flow metadata and packet captures")
        
        # Threat-specific steps
        if threat_type == "Malware C2":
            steps.extend([
                "2. Isolate affected host from network immediately",
                "3. Run full malware scan with updated signatures",
                "4. Block destination IP at firewall",
                "5. Analyze host for persistence mechanisms",
                "6. Review recent user activity and file modifications"
            ])
        
        elif threat_type == "Data Exfiltration":
            steps.extend([
                "2. Block outbound connection to destination IP",
                "3. Identify what data was accessed/transmitted",
                "4. Review user account activity and permissions",
                "5. Check for unauthorized access or credential compromise",
                "6. Implement DLP policies to prevent future incidents"
            ])
        
        elif threat_type == "Ransomware":
            steps.extend([
                "2. IMMEDIATELY isolate host - disconnect from network",
                "3. Do NOT shut down - preserve memory for forensics",
                "4. Identify ransomware variant",
                "5. Check backups and prepare for restoration",
                "6. Report to incident response team",
                "7. Do NOT pay ransom - contact law enforcement"
            ])
        
        else:
            steps.extend([
                "2. Monitor flow for continued suspicious activity",
                "3. Investigate source and destination hosts",
                "4. Review logs for related anomalies",
                "5. Consider temporary throttling if high confidence"
            ])
        
        # Final step
        if confidence > 0.8:
            steps.append(f"{len(steps)+1}. Document incident and update threat intelligence")
        
        return steps
    
    def check_llm_availability(self) -> Dict[str, bool]:
        """Check which LLM providers are available"""
        status = {
            'ollama': False,
            'groq': False
        }
        
        # Check Ollama
        try:
            response = requests.get(f"{self.ollama_host}/api/tags", timeout=5)
            status['ollama'] = response.status_code == 200
        except:
            pass
        
        # Check Groq
        status['groq'] = bool(self.groq_api_key)
        
        return status
