"""
Production Launcher for SentinelTLS - Professional TLS Threat Intelligence Platform
Robust, scalable, and production-ready deployment system
"""

import os
import sys
import subprocess
import signal
import time
import logging
from pathlib import Path
from typing import Dict, List, Optional
import json
import argparse
from multiprocessing import Process
import psutil

# Configure production logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('production.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

class ProductionLauncher:
    """Production-ready launcher for SentinelTLS"""
    
    def __init__(self, config_file: str = "production_config.json"):
        self.config_file = config_file
        self.config = self.load_config()
        self.processes = {}
        self.setup_environment()
    
    def load_config(self) -> Dict:
        """Load production configuration"""
        default_config = {
            "api": {
                "host": "0.0.0.0",
                "port": 8000,
                "workers": 4,
                "timeout": 300,
                "reload": False
            },
            "dashboard": {
                "host": "0.0.0.0",
                "port": 8501,
                "workers": 2,
                "timeout": 300
            },
            "system": {
                "max_memory_mb": 4096,
                "max_cpu_percent": 80,
                "log_level": "INFO",
                "enable_monitoring": True
            },
            "security": {
                "enable_tls": False,
                "cert_file": "",
                "key_file": "",
                "allowed_hosts": ["*"]
            },
            "performance": {
                "cache_size_mb": 512,
                "max_concurrent_analyses": 10,
                "analysis_timeout": 600
            }
        }
        
        try:
            if os.path.exists(self.config_file):
                with open(self.config_file, 'r') as f:
                    config = json.load(f)
                # Merge with defaults
                for key, value in default_config.items():
                    if key not in config:
                        config[key] = value
                return config
            else:
                # Create default config file
                with open(self.config_file, 'w') as f:
                    json.dump(default_config, f, indent=2)
                logger.info(f"Created default config file: {self.config_file}")
                return default_config
        except Exception as e:
            logger.error(f"Error loading config: {str(e)}")
            return default_config
    
    def setup_environment(self):
        """Setup production environment"""
        # Create necessary directories
        directories = [
            "logs", "uploads", "data", "models", "cache", "backups"
        ]
        
        for directory in directories:
            Path(directory).mkdir(exist_ok=True)
        
        # Set environment variables
        os.environ["PYTHONPATH"] = str(Path.cwd())
        os.environ["SENTINEL_ENV"] = "production"
        os.environ["LOG_LEVEL"] = self.config["system"]["log_level"]
        
        # Check dependencies
        self.check_dependencies()
        
        # Setup monitoring
        if self.config["system"]["enable_monitoring"]:
            self.setup_monitoring()
    
    def check_dependencies(self):
        """Check system dependencies"""
        required_packages = [
            "fastapi", "uvicorn", "streamlit", "scapy", "scikit-learn",
            "pandas", "numpy", "plotly", "requests", "psutil"
        ]
        
        missing_packages = []
        for package in required_packages:
            try:
                __import__(package)
            except ImportError:
                missing_packages.append(package)
        
        if missing_packages:
            logger.error(f"Missing required packages: {missing_packages}")
            logger.info("Install with: pip install " + " ".join(missing_packages))
            sys.exit(1)
        
        logger.info("All dependencies satisfied")
    
    def setup_monitoring(self):
        """Setup system monitoring"""
        logger.info("System monitoring enabled")
        
        # Check system resources
        memory = psutil.virtual_memory()
        cpu_count = psutil.cpu_count()
        
        logger.info(f"System: {cpu_count} CPUs, {memory.total // (1024**3)}GB RAM")
        
        # Warn if resources are limited
        if memory.total < 4 * 1024**3:  # Less than 4GB RAM
            logger.warning("Limited RAM detected. Consider increasing system resources.")
        
        if cpu_count < 4:
            logger.warning("Limited CPU cores detected. Consider upgrading hardware.")
    
    def start_api_server(self):
        """Start the API server"""
        config = self.config["api"]
        
        cmd = [
            sys.executable, "-m", "uvicorn",
            "backend.enhanced_api:app",
            f"--host={config['host']}",
            f"--port={config['port']}",
            f"--workers={config['workers']}",
            f"--timeout-keep-alive={config['timeout']}",
            "--access-log",
            "--no-use-colors"
        ]
        
        if config["reload"]:
            cmd.append("--reload")
        
        logger.info(f"Starting API server: {' '.join(cmd)}")
        
        try:
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=Path.cwd()
            )
            self.processes["api"] = process
            logger.info(f"API server started (PID: {process.pid})")
            return process
        except Exception as e:
            logger.error(f"Failed to start API server: {str(e)}")
            return None
    
    def start_dashboard(self):
        """Start the dashboard"""
        config = self.config["dashboard"]
        
        cmd = [
            sys.executable, "-m", "streamlit",
            "run", "frontend.professional_dashboard",
            f"--server.port={config['port']}",
            f"--server.address={config['host']}",
            "--server.headless=true",
            "--server.enableCORS=false",
            "--browser.gatherUsageStats=false"
        ]
        
        logger.info(f"Starting dashboard: {' '.join(cmd)}")
        
        try:
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=Path.cwd()
            )
            self.processes["dashboard"] = process
            logger.info(f"Dashboard started (PID: {process.pid})")
            return process
        except Exception as e:
            logger.error(f"Failed to start dashboard: {str(e)}")
            return None
    
    def start_monitoring_daemon(self):
        """Start monitoring daemon"""
        def monitor():
            while True:
                try:
                    # Check system resources
                    memory = psutil.virtual_memory()
                    cpu_percent = psutil.cpu_percent(interval=1)
                    
                    # Log warnings if thresholds exceeded
                    if memory.percent > 90:
                        logger.warning(f"High memory usage: {memory.percent}%")
                    
                    if cpu_percent > self.config["system"]["max_cpu_percent"]:
                        logger.warning(f"High CPU usage: {cpu_percent}%")
                    
                    # Check process health
                    for name, process in self.processes.items():
                        if process and process.poll() is not None:
                            logger.error(f"Process {name} died (PID: {process.pid})")
                            # Restart process
                            if name == "api":
                                self.start_api_server()
                            elif name == "dashboard":
                                self.start_dashboard()
                    
                    time.sleep(30)  # Check every 30 seconds
                    
                except Exception as e:
                    logger.error(f"Monitoring error: {str(e)}")
                    time.sleep(30)
        
        try:
            process = Process(target=monitor, daemon=True)
            process.start()
            self.processes["monitor"] = process
            logger.info(f"Monitoring daemon started (PID: {process.pid})")
            return process
        except Exception as e:
            logger.error(f"Failed to start monitoring: {str(e)}")
            return None
    
    def start_all_services(self):
        """Start all services"""
        logger.info("Starting SentinelTLS production services...")
        
        # Start API server
        api_process = self.start_api_server()
        if not api_process:
            logger.error("Failed to start API server")
            return False
        
        # Wait for API to be ready
        time.sleep(3)
        
        # Start dashboard
        dashboard_process = self.start_dashboard()
        if not dashboard_process:
            logger.error("Failed to start dashboard")
            return False
        
        # Start monitoring
        if self.config["system"]["enable_monitoring"]:
            monitor_process = self.start_monitoring_daemon()
        
        logger.info("All services started successfully")
        self.print_service_info()
        
        return True
    
    def print_service_info(self):
        """Print service information"""
        api_config = self.config["api"]
        dashboard_config = self.config["dashboard"]
        
        print("\n" + "="*60)
        print("🛡️  SENTINELTLS - PRODUCTION DEPLOYMENT")
        print("="*60)
        print(f"📡 API Server: http://{api_config['host']}:{api_config['port']}")
        print(f"🌐 Dashboard: http://{dashboard_config['host']}:{dashboard_config['port']}")
        print(f"📊 API Docs: http://{api_config['host']}:{api_config['port']}/docs")
        print(f"📝 Logs: production.log")
        print(f"⚙️  Config: {self.config_file}")
        print("="*60)
        print("🚀 System is ready for production use!")
        print("🔍 Press Ctrl+C to stop all services")
        print("="*60 + "\n")
    
    def stop_all_services(self):
        """Stop all services"""
        logger.info("Stopping all services...")
        
        for name, process in self.processes.items():
            if process:
                try:
                    if isinstance(process, subprocess.Popen):
                        process.terminate()
                        process.wait(timeout=10)
                    elif isinstance(process, Process):
                        process.terminate()
                        process.join(timeout=10)
                    logger.info(f"Stopped {name} service")
                except subprocess.TimeoutExpired:
                    logger.warning(f"Force killing {name} service")
                    process.kill()
                except Exception as e:
                    logger.error(f"Error stopping {name}: {str(e)}")
        
        self.processes.clear()
        logger.info("All services stopped")
    
    def run(self):
        """Run the production system"""
        try:
            # Setup signal handlers
            def signal_handler(signum, frame):
                logger.info("Received shutdown signal")
                self.stop_all_services()
                sys.exit(0)
            
            signal.signal(signal.SIGINT, signal_handler)
            signal.signal(signal.SIGTERM, signal_handler)
            
            # Start services
            if not self.start_all_services():
                sys.exit(1)
            
            # Keep running
            while True:
                time.sleep(1)
                
        except KeyboardInterrupt:
            logger.info("Received keyboard interrupt")
        except Exception as e:
            logger.error(f"Production error: {str(e)}")
        finally:
            self.stop_all_services()

def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(description="SentinelTLS Production Launcher")
    parser.add_argument("--config", default="production_config.json", 
                       help="Configuration file path")
    parser.add_argument("--dev", action="store_true", 
                       help="Run in development mode")
    parser.add_argument("--api-only", action="store_true", 
                       help="Start only API server")
    parser.add_argument("--dashboard-only", action="store_true", 
                       help="Start only dashboard")
    
    args = parser.parse_args()
    
    # Development mode overrides
    if args.dev:
        os.environ["SENTINEL_ENV"] = "development"
        logger.info("Running in development mode")
    
    launcher = ProductionLauncher(args.config)
    
    if args.api_only:
        launcher.start_api_server()
        print(f"API Server: http://localhost:{launcher.config['api']['port']}")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            launcher.stop_all_services()
    elif args.dashboard_only:
        launcher.start_dashboard()
        print(f"Dashboard: http://localhost:{launcher.config['dashboard']['port']}")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            launcher.stop_all_services()
    else:
        launcher.run()

if __name__ == "__main__":
    main()
