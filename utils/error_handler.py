"""
Professional Error Handling System for SentinelTLS
Provides comprehensive error management with user-friendly messages
"""

import logging
import traceback
from typing import Dict, Any, Optional
from enum import Enum
import json
from datetime import datetime

class ErrorSeverity(Enum):
    """Error severity levels"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class ErrorCategory(Enum):
    """Error categories"""
    FILE_ERROR = "file_error"
    NETWORK_ERROR = "network_error"
    VALIDATION_ERROR = "validation_error"
    PROCESSING_ERROR = "processing_error"
    SYSTEM_ERROR = "system_error"
    USER_ERROR = "user_error"
    SECURITY_ERROR = "security_error"

class SentinelTLError(Exception):
    """Base exception for SentinelTLS"""
    
    def __init__(self, message: str, category: ErrorCategory = ErrorCategory.SYSTEM_ERROR, 
                 severity: ErrorSeverity = ErrorSeverity.MEDIUM, details: Optional[Dict] = None):
        super().__init__(message)
        self.message = message
        self.category = category
        self.severity = severity
        self.details = details or {}
        self.timestamp = datetime.now()

class FileValidationError(SentinelTLError):
    """File validation related errors"""
    
    def __init__(self, message: str, details: Optional[Dict] = None):
        super().__init__(message, ErrorCategory.FILE_ERROR, ErrorSeverity.MEDIUM, details)

class ProcessingError(SentinelTLError):
    """Processing related errors"""
    
    def __init__(self, message: str, details: Optional[Dict] = None):
        super().__init__(message, ErrorCategory.PROCESSING_ERROR, ErrorSeverity.HIGH, details)

class NetworkError(SentinelTLError):
    """Network related errors"""
    
    def __init__(self, message: str, details: Optional[Dict] = None):
        super().__init__(message, ErrorCategory.NETWORK_ERROR, ErrorSeverity.MEDIUM, details)

class SecurityError(SentinelTLError):
    """Security related errors"""
    
    def __init__(self, message: str, details: Optional[Dict] = None):
        super().__init__(message, ErrorCategory.SECURITY_ERROR, ErrorSeverity.HIGH, details)

class ErrorHandler:
    """Professional error handling and logging system"""
    
    def __init__(self, log_file: Optional[str] = None):
        self.logger = self._setup_logger(log_file)
        self.error_history = []
    
    def _setup_logger(self, log_file: Optional[str] = None) -> logging.Logger:
        """Setup comprehensive logging system"""
        logger = logging.getLogger('sentinel_tls')
        logger.setLevel(logging.DEBUG)
        
        # Clear existing handlers
        logger.handlers.clear()
        
        # Create formatter
        formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(funcName)s:%(lineno)d - %(message)s'
        )
        
        # Console handler
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.INFO)
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)
        
        # File handler if log file specified
        if log_file:
            file_handler = logging.FileHandler(log_file)
            file_handler.setLevel(logging.DEBUG)
            file_handler.setFormatter(formatter)
            logger.addHandler(file_handler)
        
        return logger
    
    def handle_exception(self, exception: Exception, context: Optional[Dict] = None) -> Dict[str, Any]:
        """
        Handle exception and return structured error response
        
        Args:
            exception: The exception to handle
            context: Additional context information
            
        Returns:
            Dict containing error details and user-friendly message
        """
        error_id = self._generate_error_id()
        context = context or {}
        
        # Determine error type
        if isinstance(exception, SentinelTLError):
            error_type = type(exception).__name__
            message = exception.message
            category = exception.category.value
            severity = exception.severity.value
            details = exception.details
        else:
            error_type = type(exception).__name__
            message = str(exception)
            category = ErrorCategory.SYSTEM_ERROR.value
            severity = ErrorSeverity.HIGH.value
            details = {}
        
        # Create error record
        error_record = {
            'error_id': error_id,
            'error_type': error_type,
            'message': message,
            'category': category,
            'severity': severity,
            'details': details,
            'context': context,
            'timestamp': datetime.now().isoformat(),
            'traceback': traceback.format_exc()
        }
        
        # Log error
        self._log_error(error_record)
        
        # Store in history
        self.error_history.append(error_record)
        
        # Keep only last 1000 errors
        if len(self.error_history) > 1000:
            self.error_history = self.error_history[-1000:]
        
        # Return user-friendly response
        user_message = self._create_user_message(error_record)
        
        return {
            'success': False,
            'error': {
                'id': error_id,
                'type': error_type,
                'category': category,
                'severity': severity,
                'message': user_message,
                'details': details if category != ErrorCategory.SECURITY_ERROR.value else {}
            }
        }
    
    def _generate_error_id(self) -> str:
        """Generate unique error ID"""
        import uuid
        return str(uuid.uuid4())[:8].upper()
    
    def _log_error(self, error_record: Dict):
        """Log error with appropriate level"""
        severity = error_record['severity']
        message = f"[{error_record['error_id']}] {error_record['message']}"
        
        if severity == ErrorSeverity.CRITICAL.value:
            self.logger.critical(message)
        elif severity == ErrorSeverity.HIGH.value:
            self.logger.error(message)
        elif severity == ErrorSeverity.MEDIUM.value:
            self.logger.warning(message)
        else:
            self.logger.info(message)
        
        # Log detailed information
        self.logger.debug(f"Error details: {json.dumps(error_record, indent=2, default=str)}")
    
    def _create_user_message(self, error_record: Dict) -> str:
        """Create user-friendly error message"""
        category = error_record['category']
        error_type = error_record['error_type']
        
        user_messages = {
            ErrorCategory.FILE_ERROR.value: {
                'FileValidationError': "❌ File validation failed. Please ensure you're uploading a valid PCAP file.",
                'default': "❌ File processing error. Please check the file and try again."
            },
            ErrorCategory.PROCESSING_ERROR.value: {
                'ProcessingError': "⚠️ Processing error occurred. The system encountered issues analyzing the traffic.",
                'default': "⚠️ Processing error. Please try again or contact support."
            },
            ErrorCategory.NETWORK_ERROR.value: {
                'NetworkError': "🌐 Network connection error. Please check your network connection.",
                'default': "🌐 Network error. Please try again later."
            },
            ErrorCategory.SECURITY_ERROR.value: {
                'SecurityError': "🔒 Security violation detected. Action blocked for security reasons.",
                'default': "🔒 Security error. Contact administrator if this persists."
            },
            ErrorCategory.USER_ERROR.value: {
                'default': "⚠️ Invalid input. Please check your input and try again."
            },
            ErrorCategory.SYSTEM_ERROR.value: {
                'default': "⚠️ System error. Please try again or contact support."
            }
        }
        
        category_messages = user_messages.get(category, {'default': "⚠️ An error occurred."})
        return category_messages.get(error_type, category_messages['default'])
    
    def log_info(self, message: str, context: Optional[Dict] = None):
        """Log informational message"""
        self.logger.info(f"{message} {json.dumps(context or {})}")
    
    def log_warning(self, message: str, context: Optional[Dict] = None):
        """Log warning message"""
        self.logger.warning(f"{message} {json.dumps(context or {})}")
    
    def log_error(self, message: str, context: Optional[Dict] = None):
        """Log error message"""
        self.logger.error(f"{message} {json.dumps(context or {})}")
    
    def get_error_statistics(self) -> Dict:
        """Get error statistics"""
        if not self.error_history:
            return {'total_errors': 0}
        
        stats = {
            'total_errors': len(self.error_history),
            'by_category': {},
            'by_severity': {},
            'by_type': {},
            'recent_errors': []
        }
        
        for error in self.error_history:
            # Count by category
            category = error['category']
            stats['by_category'][category] = stats['by_category'].get(category, 0) + 1
            
            # Count by severity
            severity = error['severity']
            stats['by_severity'][severity] = stats['by_severity'].get(severity, 0) + 1
            
            # Count by type
            error_type = error['error_type']
            stats['by_type'][error_type] = stats['by_type'].get(error_type, 0) + 1
        
        # Recent errors (last 10)
        stats['recent_errors'] = [
            {
                'id': error['error_id'],
                'type': error['error_type'],
                'message': error['message'],
                'timestamp': error['timestamp']
            }
            for error in self.error_history[-10:]
        ]
        
        return stats

# Global error handler instance
error_handler = ErrorHandler()
