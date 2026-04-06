#!/usr/bin/env python3
"""Test script to debug import issues"""

import sys
import os

# Add current directory to Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    print("Testing imports...")
    
    # Test database import
    from database import Database
    print("✅ Database imported")
    
    # Test models import
    from models.threat import ThreatType, Threat, ThreatStatus, ThreatSeverity
    print("✅ Threat models imported")
    
    from models.prevention import ActionType, PreventionAction, ActionStatus, EnforcementLevel
    print("✅ Prevention models imported")
    
    from models.ip_reputation import ReputationLevel, IPReputation
    print("✅ IP reputation models imported")
    
    # Test services import
    from services.detection_service import DetectionService
    print("✅ Detection service imported")
    
    from services.prevention_service import PreventionService
    print("✅ Prevention service imported")
    
    # Test FastAPI import
    from fastapi import FastAPI
    print("✅ FastAPI imported")
    
    print("\n🎉 All imports successful!")
    
except ImportError as e:
    print(f"❌ Import error: {e}")
    import traceback
    traceback.print_exc()
except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()
