"""
Advanced TLS Traffic Analysis for SentinelTLS
Implements JA3/JA3S fingerprinting and metadata-based threat detection
"""

import hashlib
import json
import struct
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass
from enum import Enum
import logging
from collections import defaultdict, Counter

logger = logging.getLogger(__name__)

class TLSVersion(Enum):
    """TLS version constants"""
    SSL_3_0 = 0x0300
    TLS_1_0 = 0x0301
    TLS_1_1 = 0x0302
    TLS_1_2 = 0x0303
    TLS_1_3 = 0x0304

class CipherSuite(Enum):
    """Common cipher suites"""
    TLS_RSA_WITH_AES_128_CBC_SHA = 0x002F
    TLS_RSA_WITH_AES_256_CBC_SHA = 0x0035
    TLS_RSA_WITH_AES_128_GCM_SHA256 = 0x009C
    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 = 0xC02F
    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 = 0xC030
    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 = 0xC02B
    TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 = 0xC02C

@dataclass
class TLSHandshake:
    """TLS handshake metadata"""
    client_ip: str
    server_ip: str
    client_port: int
    server_port: int
    timestamp: float
    tls_version: int
    cipher_suites: List[int]
    extensions: List[int]
    ja3_hash: str
    ja3_string: str
    ja3s_hash: Optional[str] = None
    ja3s_string: Optional[str] = None
    certificate_info: Optional[Dict] = None
    handshake_time: Optional[float] = None
    packet_sizes: List[int] = None

@dataclass
class TLSAnomaly:
    """TLS traffic anomaly"""
    anomaly_type: str
    severity: str
    description: str
    confidence: float
    indicators: List[str]
    mitigation_advice: str

class TLSAnalyzer:
    """Advanced TLS traffic analyzer"""
    
    def __init__(self):
        self.handshakes = []
        self.ja3_database = self._load_ja3_database()
        self.suspicious_indicators = self._load_suspicious_indicators()
        self.anomaly_patterns = self._load_anomaly_patterns()
        
    def analyze_tls_flow(self, flow_data: Dict) -> Dict:
        """
        Analyze TLS flow for threats and anomalies
        
        Args:
            flow_data: Flow metadata from traffic parser
            
        Returns:
            Dict containing TLS analysis results
        """
        try:
            # Extract TLS handshake information
            handshake = self._extract_handshake_metadata(flow_data)
            if not handshake:
                return {'status': 'no_tls_traffic'}
            
            # Calculate JA3/JA3S fingerprints
            ja3_info = self._calculate_ja3_fingerprint(handshake)
            handshake.ja3_hash = ja3_info['hash']
            handshake.ja3_string = ja3_info['string']
            
            # Analyze for anomalies
            anomalies = self._detect_tls_anomalies(handshake)
            
            # Check against threat intelligence
            threat_matches = self._check_threat_intelligence(handshake)
            
            # Analyze certificate information
            cert_analysis = self._analyze_certificate(handshake)
            
            # Traffic behavior analysis
            behavior_analysis = self._analyze_traffic_behavior(flow_data)
            
            # Generate overall risk score
            risk_score = self._calculate_risk_score(anomalies, threat_matches, cert_analysis)
            
            return {
                'status': 'analysis_complete',
                'handshake': {
                    'ja3_hash': handshake.ja3_hash,
                    'ja3_string': handshake.ja3_string,
                    'tls_version': handshake.tls_version,
                    'cipher_suites': handshake.cipher_suites,
                    'extensions': handshake.extensions,
                    'client_ip': handshake.client_ip,
                    'server_ip': handshake.server_ip
                },
                'anomalies': [self._serialize_anomaly(a) for a in anomalies],
                'threat_matches': threat_matches,
                'certificate_analysis': cert_analysis,
                'behavior_analysis': behavior_analysis,
                'risk_score': risk_score,
                'recommendations': self._generate_recommendations(anomalies, threat_matches)
            }
            
        except Exception as e:
            logger.error(f"TLS analysis error: {str(e)}")
            return {'status': 'analysis_error', 'error': str(e)}
    
    def _extract_handshake_metadata(self, flow_data: Dict) -> Optional[TLSHandshake]:
        """Extract TLS handshake metadata from flow data"""
        try:
            # Check if this is TLS traffic
            if not self._is_tls_traffic(flow_data):
                return None
            
            # Extract basic flow information
            client_ip = flow_data.get('src_ip', 'unknown')
            server_ip = flow_data.get('dst_ip', 'unknown')
            client_port = flow_data.get('src_port', 0)
            server_port = flow_data.get('dst_port', 0)
            timestamp = flow_data.get('timestamp', 0)
            
            # Extract TLS-specific metadata
            tls_metadata = flow_data.get('tls_metadata', {})
            
            # Parse TLS version
            tls_version = tls_metadata.get('tls_version', TLSVersion.TLS_1_2.value)
            
            # Extract cipher suites
            cipher_suites = tls_metadata.get('cipher_suites', [])
            
            # Extract extensions
            extensions = tls_metadata.get('extensions', [])
            
            # Extract packet sizes for timing analysis
            packet_sizes = flow_data.get('packet_sizes', [])
            
            return TLSHandshake(
                client_ip=client_ip,
                server_ip=server_ip,
                client_port=client_port,
                server_port=server_port,
                timestamp=timestamp,
                tls_version=tls_version,
                cipher_suites=cipher_suites,
                extensions=extensions,
                ja3_hash='',
                ja3_string='',
                packet_sizes=packet_sizes
            )
            
        except Exception as e:
            logger.error(f"Error extracting handshake metadata: {str(e)}")
            return None
    
    def _is_tls_traffic(self, flow_data: Dict) -> bool:
        """Determine if flow contains TLS traffic"""
        # Check destination port
        dst_port = flow_data.get('dst_port', 0)
        if dst_port in [443, 8443, 993, 995, 465, 636, 989, 990]:
            return True
        
        # Check for TLS metadata
        if 'tls_metadata' in flow_data:
            return True
        
        # Check for TLS protocol signatures
        protocol = flow_data.get('protocol', '').lower()
        if 'tls' in protocol or 'ssl' in protocol:
            return True
        
        return False
    
    def _calculate_ja3_fingerprint(self, handshake: TLSHandshake) -> Dict:
        """Calculate JA3 fingerprint"""
        try:
            # JA3 format: Version,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats
            ja3_parts = []
            
            # TLS Version
            ja3_parts.append(str(handshake.tls_version))
            
            # Cipher Suites
            cipher_str = ','.join([str(cs) for cs in sorted(handshake.cipher_suites)])
            ja3_parts.append(cipher_str)
            
            # Extensions
            ext_str = ','.join([str(ext) for ext in sorted(handshake.extensions)])
            ja3_parts.append(ext_str)
            
            # Elliptic Curves (if available)
            curves = handshake.extensions.get('elliptic_curves', [])
            curve_str = ','.join([str(c) for c in sorted(curves)])
            ja3_parts.append(curve_str)
            
            # Elliptic Curve Point Formats (if available)
            point_formats = handshake.extensions.get('elliptic_curve_point_formats', [])
            point_str = ','.join([str(p) for p in sorted(point_formats)])
            ja3_parts.append(point_str)
            
            # Create JA3 string
            ja3_string = ','.join(ja3_parts)
            
            # Calculate MD5 hash
            ja3_hash = hashlib.md5(ja3_string.encode()).hexdigest()
            
            return {
                'string': ja3_string,
                'hash': ja3_hash
            }
            
        except Exception as e:
            logger.error(f"Error calculating JA3 fingerprint: {str(e)}")
            return {'string': '', 'hash': ''}
    
    def _detect_tls_anomalies(self, handshake: TLSHandshake) -> List[TLSAnomaly]:
        """Detect TLS traffic anomalies"""
        anomalies = []
        
        # Check for suspicious JA3 hash
        if handshake.ja3_hash in self.ja3_database['malicious']:
            anomalies.append(TLSAnomaly(
                anomaly_type="malicious_ja3",
                severity="high",
                description=f"Malicious JA3 fingerprint detected: {handshake.ja3_hash}",
                confidence=0.9,
                indicators=[f"JA3 hash matches known malware: {handshake.ja3_hash}"],
                mitigation_advice="Block source IP and investigate for malware infection"
            ))
        
        # Check for weak TLS version
        if handshake.tls_version < TLSVersion.TLS_1_2.value:
            anomalies.append(TLSAnomaly(
                anomaly_type="weak_tls_version",
                severity="medium",
                description=f"Weak TLS version in use: {handshake.tls_version}",
                confidence=0.7,
                indicators=[f"TLS version {handshake.tls_version} is deprecated"],
                mitigation_advice="Upgrade to TLS 1.2 or higher"
            ))
        
        # Check for suspicious cipher suites
        weak_ciphers = [0x0005, 0x000A, 0x002F, 0x0035]  # Weak cipher suites
        for cipher in handshake.cipher_suites:
            if cipher in weak_ciphers:
                anomalies.append(TLSAnomaly(
                    anomaly_type="weak_cipher_suite",
                    severity="medium",
                    description=f"Weak cipher suite detected: {cipher}",
                    confidence=0.6,
                    indicators=[f"Cipher suite {cipher} is considered weak"],
                    mitigation_advice="Disable weak cipher suites in server configuration"
                ))
        
        # Check for missing security extensions
        security_extensions = [0x0000, 0x0005, 0x000A, 0x000B, 0x000D, 0x0017]  # SNI, ALPN, etc.
        missing_security = [ext for ext in security_extensions if ext not in handshake.extensions]
        if missing_security:
            anomalies.append(TLSAnomaly(
                anomaly_type="missing_security_extensions",
                severity="low",
                description=f"Missing security extensions: {missing_security}",
                confidence=0.5,
                indicators=[f"Extensions {missing_security} not present"],
                mitigation_advice="Enable modern TLS extensions for better security"
            ))
        
        # Analyze timing patterns
        if handshake.packet_sizes:
            timing_anomaly = self._analyze_timing_patterns(handshake.packet_sizes)
            if timing_anomaly:
                anomalies.append(timing_anomaly)
        
        return anomalies
    
    def _analyze_timing_patterns(self, packet_sizes: List[int]) -> Optional[TLSAnomaly]:
        """Analyze packet timing patterns for anomalies"""
        try:
            if len(packet_sizes) < 3:
                return None
            
            # Check for beaconing patterns (consistent packet sizes)
            unique_sizes = len(set(packet_sizes))
            total_packets = len(packet_sizes)
            
            if unique_sizes == 1 and total_packets > 5:
                return TLSAnomaly(
                    anomaly_type="beaconing_pattern",
                    severity="high",
                    description="Consistent packet sizes suggest beaconing behavior",
                    confidence=0.8,
                    indicators=[f"All {total_packets} packets have same size: {packet_sizes[0]} bytes"],
                    mitigation_advice="Investigate for C2 communication or automated malware"
                )
            
            # Check for unusual size patterns
            avg_size = sum(packet_sizes) / len(packet_sizes)
            if avg_size < 100 and total_packets > 10:
                return TLSAnomaly(
                    anomaly_type="small_packet_pattern",
                    severity="medium",
                    description=f"Unusual pattern of small packets (avg: {avg_size:.1f} bytes)",
                    confidence=0.6,
                    indicators=[f"Average packet size: {avg_size:.1f} bytes"],
                    mitigation_advice="Monitor for data exfiltration or covert channels"
                )
            
        except Exception as e:
            logger.error(f"Error analyzing timing patterns: {str(e)}")
        
        return None
    
    def _check_threat_intelligence(self, handshake: TLSHandshake) -> Dict:
        """Check against threat intelligence databases"""
        matches = {
            'ja3_matches': [],
            'ip_reputation': [],
            'domain_reputation': []
        }
        
        # Check JA3 against known malicious fingerprints
        if handshake.ja3_hash in self.ja3_database['malicious']:
            matches['ja3_matches'].append({
                'ja3_hash': handshake.ja3_hash,
                'threat_type': self.ja3_database['malicious'][handshake.ja3_hash],
                'confidence': 0.9
            })
        
        # Check IP reputation (simplified)
        suspicious_ips = self.suspicious_indicators.get('ips', [])
        if handshake.server_ip in suspicious_ips:
            matches['ip_reputation'].append({
                'ip': handshake.server_ip,
                'reputation': 'suspicious',
                'reason': 'Known suspicious server'
            })
        
        return matches
    
    def _analyze_certificate(self, handshake: TLSHandshake) -> Dict:
        """Analyze TLS certificate information"""
        cert_info = handshake.certificate_info or {}
        
        analysis = {
            'certificate_valid': True,
            'issues': [],
            'warnings': []
        }
        
        # Check for self-signed certificates
        if cert_info.get('self_signed', False):
            analysis['warnings'].append("Self-signed certificate detected")
        
        # Check certificate expiration
        if cert_info.get('expired', False):
            analysis['issues'].append("Certificate has expired")
            analysis['certificate_valid'] = False
        
        # Check for weak signature algorithms
        sig_alg = cert_info.get('signature_algorithm', '')
        if 'sha1' in sig_alg.lower() or 'md5' in sig_alg.lower():
            analysis['issues'].append(f"Weak signature algorithm: {sig_alg}")
        
        # Check certificate chain
        chain_length = cert_info.get('chain_length', 0)
        if chain_length == 0:
            analysis['warnings'].append("No certificate chain available")
        
        return analysis
    
    def _analyze_traffic_behavior(self, flow_data: Dict) -> Dict:
        """Analyze traffic behavior patterns"""
        behavior = {
            'connection_pattern': 'normal',
            'data_transfer_pattern': 'normal',
            'timing_pattern': 'normal',
            'suspicious_indicators': []
        }
        
        # Analyze connection patterns
        duration = flow_data.get('duration', 0)
        packet_count = flow_data.get('packet_count', 0)
        
        if duration > 3600 and packet_count < 10:  # Long connection with few packets
            behavior['connection_pattern'] = 'suspicious'
            behavior['suspicious_indicators'].append('Long-lived connection with minimal activity')
        
        # Analyze data transfer patterns
        bytes_sent = flow_data.get('forward_bytes', 0)
        bytes_received = flow_data.get('backward_bytes', 0)
        
        if bytes_sent > 1000000 and bytes_received < 10000:  # Large upload, small download
            behavior['data_transfer_pattern'] = 'exfiltration_suspicious'
            behavior['suspicious_indicators'].append('Asymmetric data transfer (possible exfiltration)')
        
        return behavior
    
    def _calculate_risk_score(self, anomalies: List[TLSAnomaly], threat_matches: Dict, 
                            cert_analysis: Dict) -> Dict:
        """Calculate overall risk score"""
        score = 0
        max_score = 100
        
        # Score from anomalies
        for anomaly in anomalies:
            if anomaly.severity == 'critical':
                score += 30
            elif anomaly.severity == 'high':
                score += 20
            elif anomaly.severity == 'medium':
                score += 10
            elif anomaly.severity == 'low':
                score += 5
        
        # Score from threat matches
        if threat_matches['ja3_matches']:
            score += 25
        if threat_matches['ip_reputation']:
            score += 15
        
        # Score from certificate issues
        score += len(cert_analysis['issues']) * 10
        score += len(cert_analysis['warnings']) * 5
        
        # Cap at max_score
        score = min(score, max_score)
        
        # Determine risk level
        if score >= 80:
            risk_level = 'critical'
        elif score >= 60:
            risk_level = 'high'
        elif score >= 40:
            risk_level = 'medium'
        elif score >= 20:
            risk_level = 'low'
        else:
            risk_level = 'minimal'
        
        return {
            'score': score,
            'max_score': max_score,
            'level': risk_level,
            'factors': {
                'anomalies': len(anomalies),
                'threat_matches': len(threat_matches['ja3_matches']) + len(threat_matches['ip_reputation']),
                'certificate_issues': len(cert_analysis['issues']),
                'certificate_warnings': len(cert_analysis['warnings'])
            }
        }
    
    def _generate_recommendations(self, anomalies: List[TLSAnomaly], threat_matches: Dict) -> List[str]:
        """Generate security recommendations"""
        recommendations = []
        
        # Based on anomalies
        for anomaly in anomalies:
            recommendations.append(anomaly.mitigation_advice)
        
        # Based on threat matches
        if threat_matches['ja3_matches']:
            recommendations.append("Implement JA3-based blocking for known malicious fingerprints")
        
        if threat_matches['ip_reputation']:
            recommendations.append("Block connections to suspicious IP addresses")
        
        # General recommendations
        if not recommendations:
            recommendations.append("Continue monitoring TLS traffic patterns")
        
        return list(set(recommendations))  # Remove duplicates
    
    def _serialize_anomaly(self, anomaly: TLSAnomaly) -> Dict:
        """Serialize anomaly to dictionary"""
        return {
            'type': anomaly.anomaly_type,
            'severity': anomaly.severity,
            'description': anomaly.description,
            'confidence': anomaly.confidence,
            'indicators': anomaly.indicators,
            'mitigation_advice': anomaly.mitigation_advice
        }
    
    def _load_ja3_database(self) -> Dict:
        """Load JA3 fingerprint database"""
        # Simplified JA3 database - in production, load from external threat intelligence
        return {
            'malicious': {
                'a4801d871815127d6618073c5c5b1bb2': 'Emotet',
                'c8d3b5c4a2b1e8f9a6d7c5b4a3d2e1f0': 'Trickbot',
                'b3d2c1a0e9f8d7c6b5a4e3d2c1b0a9f': 'Dridex'
            }
        }
    
    def _load_suspicious_indicators(self) -> Dict:
        """Load suspicious indicators database"""
        return {
            'ips': [
                '192.168.100.100',  # Example suspicious IP
                '10.0.0.666'        # Example suspicious IP
            ]
        }
    
    def _load_anomaly_patterns(self) -> Dict:
        """Load anomaly detection patterns"""
        return {
            'beaconing': {
                'consistent_packet_sizes': True,
                'regular_intervals': True,
                'min_packets': 5
            },
            'exfiltration': {
                'asymmetric_ratio': True,
                'large_uploads': True,
                'small_downloads': True
            }
        }
