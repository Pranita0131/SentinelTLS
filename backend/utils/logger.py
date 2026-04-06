"""
Logger Utility - Production-grade logging system
"""

import logging
import logging.handlers
import os
from datetime import datetime
from typing import Optional
import json

def setup_logger(name: str, log_file: Optional[str] = None, level: str = "INFO") -> logging.Logger:
    """
    Setup production-grade logger
    
    Args:
        name: Logger name
        log_file: Log file path (optional)
        level: Logging level
        
    Returns:
        Configured logger
    """
    logger = logging.getLogger(name)
    
    # Clear existing handlers
    logger.handlers.clear()
    
    # Set log level
    log_level = getattr(logging, level.upper(), logging.INFO)
    logger.setLevel(log_level)
    
    # Create formatter
    formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(funcName)s:%(lineno)d - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    
    # Console handler
    console_handler = logging.StreamHandler()
    console_handler.setLevel(log_level)
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)
    
    # File handler (if specified)
    if log_file:
        # Create logs directory if it doesn't exist
        log_dir = os.path.dirname(log_file)
        if log_dir and not os.path.exists(log_dir):
            os.makedirs(log_dir)
        
        # Rotating file handler
        file_handler = logging.handlers.RotatingFileHandler(
            log_file,
            maxBytes=10*1024*1024,  # 10MB
            backupCount=5
        )
        file_handler.setLevel(logging.DEBUG)  # File gets all logs
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
    
    return logger

class StructuredLogger:
    """Structured logger for JSON logging"""
    
    def __init__(self, name: str, log_file: Optional[str] = None):
        self.logger = setup_logger(name, log_file)
        self.name = name
    
    def log_event(self, level: str, event: str, **kwargs):
        """Log structured event"""
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "logger": self.name,
            "level": level,
            "event": event,
            **kwargs
        }
        
        # Convert to JSON for file logging
        if hasattr(self.logger.handlers[0], 'baseFilename'):
            # File handler
            self.logger.info(json.dumps(log_entry))
        else:
            # Console handler
            self.logger.info(f"{event}: {json.dumps(kwargs)}")
    
    def log_security_event(self, event: str, user: str, ip: str, **kwargs):
        """Log security event"""
        self.log_event("SECURITY", event, user=user, ip=ip, **kwargs)
    
    def log_api_event(self, method: str, endpoint: str, status: int, user: str = None, **kwargs):
        """Log API event"""
        self.log_event("API", f"{method} {endpoint}", status=status, user=user, **kwargs)
    
    def log_detection_event(self, threat_type: str, source_ip: str, confidence: float, **kwargs):
        """Log detection event"""
        self.log_event("DETECTION", f"{threat_type} detected", 
                       threat_type=threat_type, source_ip=source_ip, confidence=confidence, **kwargs)
    
    def log_prevention_event(self, action_type: str, target_ip: str, status: str, **kwargs):
        """Log prevention event"""
        self.log_event("PREVENTION", f"{action_type} on {target_ip}", 
                       action_type=action_type, target_ip=target_ip, status=status, **kwargs)
    
    def log_error(self, error: str, exception: Exception = None, **kwargs):
        """Log error with exception details"""
        error_data = {"error": error}
        if exception:
            error_data["exception_type"] = type(exception).__name__
            error_data["exception_message"] = str(exception)
        
        error_data.update(kwargs)
        self.log_event("ERROR", error, **error_data)

# Create structured logger instances
security_logger = StructuredLogger("sentinel_security", "logs/security.log")
api_logger = StructuredLogger("sentinel_api", "logs/api.log")
detection_logger = StructuredLogger("sentinel_detection", "logs/detection.log")
prevention_logger = StructuredLogger("sentinel_prevention", "logs/prevention.log")
