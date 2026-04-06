"""
Professional File Validation System for SentinelTLS
Handles PCAP file validation with comprehensive checks
"""

import os
import struct
import hashlib
from typing import Tuple, Dict, Optional
from pathlib import Path
import logging

logger = logging.getLogger(__name__)

class FileValidator:
    """Professional file validation with comprehensive security checks"""
    
    # PCAP file magic numbers
    PCAP_MAGIC_BIG_ENDIAN = b'\xa1\xb2\xc3\xd4'
    PCAP_MAGIC_LITTLE_ENDIAN = b'\xd4\xc3\xb2\xa1'
    PCAPNG_MAGIC = b'\x0a\x0d\x0d\x0a'
    
    # Maximum file size (100MB)
    MAX_FILE_SIZE = 100 * 1024 * 1024
    
    # Minimum file size (1KB)
    MIN_FILE_SIZE = 1024
    
    def __init__(self):
        self.validation_results = {}
    
    def validate_pcap_file(self, file_path: str) -> Tuple[bool, Dict]:
        """
        Comprehensive PCAP file validation
        
        Returns:
            Tuple[bool, Dict]: (is_valid, validation_details)
        """
        validation_details = {
            'file_path': file_path,
            'file_exists': False,
            'file_size': 0,
            'file_type': 'unknown',
            'magic_bytes': None,
            'is_valid_format': False,
            'is_readable': False,
            'checksum': None,
            'errors': [],
            'warnings': [],
            'metadata': {}
        }
        
        try:
            # Check if file exists
            if not os.path.exists(file_path):
                validation_details['errors'].append("File does not exist")
                return False, validation_details
            
            validation_details['file_exists'] = True
            
            # Check file size
            file_size = os.path.getsize(file_path)
            validation_details['file_size'] = file_size
            
            if file_size < self.MIN_FILE_SIZE:
                validation_details['errors'].append(
                    f"File too small: {file_size} bytes (minimum: {self.MIN_FILE_SIZE} bytes)"
                )
                return False, validation_details
            
            if file_size > self.MAX_FILE_SIZE:
                validation_details['errors'].append(
                    f"File too large: {file_size} bytes (maximum: {self.MAX_FILE_SIZE} bytes)"
                )
                return False, validation_details
            
            # Check file readability
            try:
                with open(file_path, 'rb') as f:
                    # Read magic bytes
                    magic_bytes = f.read(4)
                    validation_details['magic_bytes'] = magic_bytes.hex()
                    
                    # Validate file format
                    is_valid_format = self._validate_pcap_format(magic_bytes)
                    validation_details['is_valid_format'] = is_valid_format
                    
                    if not is_valid_format:
                        validation_details['errors'].append(
                            f"Invalid PCAP format. Magic bytes: {magic_bytes.hex()}"
                        )
                        return False, validation_details
                    
                    # Determine file type
                    if magic_bytes == self.PCAP_MAGIC_BIG_ENDIAN or magic_bytes == self.PCAP_MAGIC_LITTLE_ENDIAN:
                        validation_details['file_type'] = 'PCAP'
                    elif magic_bytes == self.PCAPNG_MAGIC:
                        validation_details['file_type'] = 'PCAPNG'
                    
                    # Calculate checksum
                    f.seek(0)
                    file_content = f.read()
                    checksum = hashlib.sha256(file_content).hexdigest()
                    validation_details['checksum'] = checksum
                    
                    # Extract metadata
                    metadata = self._extract_pcap_metadata(f, magic_bytes)
                    validation_details['metadata'] = metadata
                    
                    validation_details['is_readable'] = True
                    
            except PermissionError:
                validation_details['errors'].append("Permission denied reading file")
                return False, validation_details
            except Exception as e:
                validation_details['errors'].append(f"Error reading file: {str(e)}")
                return False, validation_details
            
            # Final validation
            is_valid = (
                validation_details['file_exists'] and
                validation_details['is_valid_format'] and
                validation_details['is_readable'] and
                len(validation_details['errors']) == 0
            )
            
            if is_valid:
                logger.info(f"File validation successful: {file_path}")
            else:
                logger.warning(f"File validation failed: {file_path} - {validation_details['errors']}")
            
            return is_valid, validation_details
            
        except Exception as e:
            validation_details['errors'].append(f"Validation error: {str(e)}")
            logger.error(f"File validation error: {str(e)}")
            return False, validation_details
    
    def _validate_pcap_format(self, magic_bytes: bytes) -> bool:
        """Validate PCAP magic bytes"""
        return (
            magic_bytes == self.PCAP_MAGIC_BIG_ENDIAN or
            magic_bytes == self.PCAP_MAGIC_LITTLE_ENDIAN or
            magic_bytes == self.PCAPNG_MAGIC
        )
    
    def _extract_pcap_metadata(self, file_handle, magic_bytes: bytes) -> Dict:
        """Extract metadata from PCAP file"""
        metadata = {}
        
        try:
            file_handle.seek(0)
            
            if magic_bytes in [self.PCAP_MAGIC_BIG_ENDIAN, self.PCAP_MAGIC_LITTLE_ENDIAN]:
                # PCAP format
                metadata = self._extract_pcap_classic_metadata(file_handle, magic_bytes)
            elif magic_bytes == self.PCAPNG_MAGIC:
                # PCAPNG format
                metadata = self._extract_pcapng_metadata(file_handle)
            
        except Exception as e:
            metadata['extraction_error'] = str(e)
            logger.warning(f"Error extracting PCAP metadata: {str(e)}")
        
        return metadata
    
    def _extract_pcap_classic_metadata(self, file_handle, magic_bytes: bytes) -> Dict:
        """Extract metadata from classic PCAP format"""
        metadata = {}
        
        try:
            # Read header
            header = file_handle.read(24)
            
            if len(header) < 24:
                metadata['error'] = "Invalid PCAP header"
                return metadata
            
            # Parse header based on endianness
            if magic_bytes == self.PCAP_MAGIC_BIG_ENDIAN:
                # Big endian
                version_major = struct.unpack('>H', header[4:6])[0]
                version_minor = struct.unpack('>H', header[6:8])[0]
                thiszone = struct.unpack('>i', header[8:12])[0]
                sigfigs = struct.unpack('>I', header[12:16])[0]
                snaplen = struct.unpack('>I', header[16:20])[0]
                network = struct.unpack('>I', header[20:24])[0]
            else:
                # Little endian
                version_major = struct.unpack('<H', header[4:6])[0]
                version_minor = struct.unpack('<H', header[6:8])[0]
                thiszone = struct.unpack('<i', header[8:12])[0]
                sigfigs = struct.unpack('<I', header[12:16])[0]
                snaplen = struct.unpack('<I', header[16:20])[0]
                network = struct.unpack('<I', header[20:24])[0]
            
            metadata.update({
                'format': 'PCAP',
                'version_major': version_major,
                'version_minor': version_minor,
                'timezone': thiszone,
                'accuracy': sigfigs,
                'snapshot_length': snaplen,
                'network_type': network,
                'network_name': self._get_network_type_name(network)
            })
            
            # Count packets (sample)
            packet_count = 0
            while True:
                packet_header = file_handle.read(16)
                if len(packet_header) < 16:
                    break
                
                # Extract packet length
                if magic_bytes == self.PCAP_MAGIC_BIG_ENDIAN:
                    caplen = struct.unpack('>I', packet_header[8:12])[0]
                else:
                    caplen = struct.unpack('<I', packet_header[8:12])[0]
                
                # Skip packet data
                file_handle.seek(caplen, 1)
                packet_count += 1
                
                # Limit packet counting for performance
                if packet_count >= 1000:
                    metadata['packet_count_sample'] = f">{packet_count}"
                    break
            
            if 'packet_count_sample' not in metadata:
                metadata['packet_count'] = packet_count
            
        except Exception as e:
            metadata['extraction_error'] = str(e)
        
        return metadata
    
    def _extract_pcapng_metadata(self, file_handle) -> Dict:
        """Extract metadata from PCAPNG format"""
        metadata = {'format': 'PCAPNG'}
        
        try:
            file_handle.seek(8)  # Skip magic and version
            
            # Read section header
            while True:
                section_header = file_handle.read(12)
                if len(section_header) < 12:
                    break
                
                # Parse section header
                section_type = struct.unpack('<I', section_header[0:4])[0]
                section_length = struct.unpack('<I', section_header[4:8])[0]
                
                if section_type == 0x0A0D0D0A:  # Section Header Block
                    metadata['section_type'] = 'Section Header'
                    break
                else:
                    # Skip to next section
                    file_handle.seek(section_length - 12, 1)
            
        except Exception as e:
            metadata['extraction_error'] = str(e)
        
        return metadata
    
    def _get_network_type_name(self, network_type: int) -> str:
        """Get network type name from number"""
        network_types = {
            1: "Ethernet",
            6: "Token Ring",
            10: "FDDI",
            0: "Null/Loopback",
            101: "Raw IP",
            113: "Linux SLL",
            228: "Raw IPv4",
            229: "Raw IPv6"
        }
        return network_types.get(network_type, f"Unknown ({network_type})")
    
    def get_validation_summary(self, validation_details: Dict) -> str:
        """Get human-readable validation summary"""
        if validation_details['is_readable'] and validation_details['is_valid_format']:
            return f"✅ Valid {validation_details['file_type']} file ({validation_details['file_size']:,} bytes)"
        else:
            errors = validation_details['errors']
            return f"❌ Invalid file: {'; '.join(errors[:3])}"
