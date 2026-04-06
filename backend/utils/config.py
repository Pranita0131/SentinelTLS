"""
Configuration Utility - Production-grade configuration management
"""

import os
from typing import Optional
from pathlib import Path

class Config:
    """Production-grade configuration management"""
    
    def __init__(self):
        # Database configuration
        self.database_path = os.getenv("DATABASE_PATH", "data/sentinel_tls.db")
        self.database_url = os.getenv("DATABASE_URL", f"sqlite:///{self.database_path}")
        
        # API configuration
        self.api_host = os.getenv("API_HOST", "0.0.0.0")
        self.api_port = int(os.getenv("API_PORT", 8000))
        self.api_workers = int(os.getenv("API_WORKERS", 4))
        self.api_timeout = int(os.getenv("API_TIMEOUT", 300))
        
        # Security configuration
        self.jwt_secret = os.getenv("JWT_SECRET", "your-secret-key-change-in-production")
        self.jwt_algorithm = os.getenv("JWT_ALGORITHM", "HS256")
        self.jwt_expiration = int(os.getenv("JWT_EXPIRATION", 3600))
        
        # Logging configuration
        self.log_level = os.getenv("LOG_LEVEL", "INFO")
        self.log_file = os.getenv("LOG_FILE", "logs/sentinel_tls.log")
        self.log_max_size = int(os.getenv("LOG_MAX_SIZE", 10485760))  # 10MB
        self.log_backup_count = int(os.getenv("LOG_BACKUP_COUNT", 5))
        
        # Detection configuration
        self.detection_threshold = float(os.getenv("DETECTION_THRESHOLD", 0.5))
        self.auto_prevention_enabled = os.getenv("AUTO_PREVENTION_ENABLED", "true").lower() == "true"
        self.auto_prevention_threshold = float(os.getenv("AUTO_PREVENTION_THRESHOLD", 0.7))
        
        # Prevention configuration
        self.default_block_duration = int(os.getenv("DEFAULT_BLOCK_DURATION", 3600))
        self.default_throttle_rate = int(os.getenv("DEFAULT_THROTTLE_RATE", 100))
        self.enforcement_level = os.getenv("ENFORCEMENT_LEVEL", "simulated")
        
        # Analytics configuration
        self.metrics_retention_days = int(os.getenv("METRICS_RETENTION_DAYS", 30))
        self.analytics_cache_ttl = int(os.getenv("ANALYTICS_CACHE_TTL", 300))
        
        # File paths
        self.data_dir = Path("data")
        self.logs_dir = Path("logs")
        self.uploads_dir = Path("uploads")
        self.models_dir = Path("models")
        
        # Debug mode
        self.debug = os.getenv("DEBUG", "false").lower() == "true"
        
        # Create directories
        self._create_directories()
    
    def _create_directories(self):
        """Create necessary directories"""
        directories = [
            self.data_dir,
            self.logs_dir,
            self.uploads_dir,
            self.models_dir
        ]
        
        for directory in directories:
            directory.mkdir(exist_ok=True)
    
    @property
    def database_path_str(self) -> str:
        """Get database path as string"""
        return str(self.database_path)
    
    @property
    def log_file_str(self) -> str:
        """Get log file path as string"""
        return str(self.log_file)
    
    def get_database_url(self) -> str:
        """Get database URL"""
        return self.database_url
    
    def is_production(self) -> bool:
        """Check if running in production"""
        return not self.debug
    
    def get_cors_origins(self) -> list:
        """Get CORS origins"""
        if self.is_production():
            return ["https://yourdomain.com"]  # Production domains
        else:
            return ["*"]  # Allow all origins in development
    
    def get_enforcement_level(self) -> str:
        """Get enforcement level"""
        valid_levels = ["simulated", "enforced", "recommended"]
        if self.enforcement_level not in valid_levels:
            return "simulated"
        return self.enforcement_level
    
    def validate(self) -> list:
        """Validate configuration"""
        errors = []
        
        # Validate required fields
        if not self.jwt_secret or self.jwt_secret == "your-secret-key-change-in-production":
            if self.is_production():
                errors.append("JWT_SECRET must be set in production")
        
        # Validate numeric values
        if self.api_port < 1 or self.api_port > 65535:
            errors.append("API_PORT must be between 1 and 65535")
        
        if self.api_workers < 1 or self.api_workers > 16:
            errors.append("API_WORKERS must be between 1 and 16")
        
        if self.detection_threshold < 0 or self.detection_threshold > 1:
            errors.append("DETECTION_THRESHOLD must be between 0 and 1")
        
        if self.auto_prevention_threshold < 0 or self.auto_prevention_threshold > 1:
            errors.append("AUTO_PREVENTION_THRESHOLD must be between 0 and 1")
        
        # Validate file paths
        try:
            Path(self.database_path).parent.mkdir(exist_ok=True)
        except Exception as e:
            errors.append(f"Cannot create database directory: {str(e)}")
        
        try:
            Path(self.log_file).parent.mkdir(exist_ok=True)
        except Exception as e:
            errors.append(f"Cannot create log directory: {str(e)}")
        
        return errors

# Global configuration instance
config = Config()
