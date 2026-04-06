"""
SentinelTLS Database Layer
Production-grade database management with SQLite
"""

import sqlite3
import aiosqlite
import json
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from contextlib import asynccontextmanager
import logging
from utils.config import Config

logger = logging.getLogger(__name__)

class Database:
    """Production-grade database manager"""
    
    def __init__(self):
        self.db_path = Config().database_path
        self.connection_pool = None
        
    async def initialize(self):
        """Initialize database and create tables"""
        await self._create_tables()
        await self._seed_data()
        logger.info("✅ Database initialized successfully")
        
    async def _create_tables(self):
        """Create all database tables"""
        async with aiosqlite.connect(self.db_path) as db:
            # Threats table
            await db.execute("""
                CREATE TABLE IF NOT EXISTS threats (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    threat_id TEXT UNIQUE NOT NULL,
                    threat_type TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    dest_ip TEXT NOT NULL,
                    source_port INTEGER,
                    dest_port INTEGER,
                    confidence REAL NOT NULL,
                    anomaly_score REAL NOT NULL,
                    risk_score REAL NOT NULL,
                    status TEXT DEFAULT 'active',
                    description TEXT,
                    indicators TEXT,  -- JSON array
                    detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    resolved_at TIMESTAMP,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # Prevention actions table
            await db.execute("""
                CREATE TABLE IF NOT EXISTS prevention_actions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    action_id TEXT UNIQUE NOT NULL,
                    threat_id TEXT,
                    action_type TEXT NOT NULL,
                    target_ip TEXT NOT NULL,
                    target_port INTEGER,
                    status TEXT DEFAULT 'pending',
                    reason TEXT NOT NULL,
                    details TEXT,  -- JSON object
                    executed_at TIMESTAMP,
                    expires_at TIMESTAMP,
                    created_by TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (threat_id) REFERENCES threats (threat_id)
                )
            """)
            
            # IP reputation table
            await db.execute("""
                CREATE TABLE IF NOT EXISTS ip_reputation (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT UNIQUE NOT NULL,
                    reputation_score REAL DEFAULT 0.0,
                    threat_count INTEGER DEFAULT 0,
                    last_seen TIMESTAMP,
                    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    details TEXT,  -- JSON object
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # Analytics metrics table
            await db.execute("""
                CREATE TABLE IF NOT EXISTS analytics_metrics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    metric_type TEXT NOT NULL,
                    metric_value REAL NOT NULL,
                    metadata TEXT,  -- JSON object
                    recorded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # Audit logs table
            await db.execute("""
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id TEXT,
                    action TEXT NOT NULL,
                    resource_type TEXT,
                    resource_id TEXT,
                    details TEXT,  -- JSON object
                    ip_address TEXT,
                    user_agent TEXT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # Create indexes for performance
            await db.execute("CREATE INDEX IF NOT EXISTS idx_threats_source_ip ON threats(source_ip)")
            await db.execute("CREATE INDEX IF NOT EXISTS idx_threats_status ON threats(status)")
            await db.execute("CREATE INDEX IF NOT EXISTS idx_prevention_target_ip ON prevention_actions(target_ip)")
            await db.execute("CREATE INDEX IF NOT EXISTS idx_prevention_status ON prevention_actions(status)")
            await db.execute("CREATE INDEX IF NOT EXISTS idx_ip_reputation_ip ON ip_reputation(ip_address)")
            await db.execute("CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp)")
            
            await db.commit()
            
    async def _seed_data(self):
        """Seed initial data"""
        async with aiosqlite.connect(self.db_path) as db:
            # Check if data exists
            cursor = await db.execute("SELECT COUNT(*) FROM ip_reputation")
            count = (await cursor.fetchone())[0]
            
            if count == 0:
                # Seed some known malicious IPs for demo
                malicious_ips = [
                    ("192.168.100.100", -0.8, 5, "Known C2 server"),
                    ("10.0.0.666", -0.9, 3, "Suspicious internal host"),
                    ("203.0.113.45", -0.7, 2, "Malware distribution")
                ]
                
                for ip, score, count, desc in malicious_ips:
                    await db.execute("""
                        INSERT INTO ip_reputation 
                        (ip_address, reputation_score, threat_count, details)
                        VALUES (?, ?, ?, ?)
                    """, (ip, score, count, json.dumps({"description": desc})))
                
                await db.commit()
                logger.info("✅ Seed data inserted")
    
    async def health_check(self) -> Dict:
        """Database health check"""
        try:
            async with aiosqlite.connect(self.db_path) as db:
                await db.execute("SELECT 1")
                return {"healthy": True, "message": "Database connection OK"}
        except Exception as e:
            return {"healthy": False, "message": f"Database error: {str(e)}"}
    
    async def close(self):
        """Close database connections"""
        if self.connection_pool:
            await self.connection_pool.close()
        logger.info("✅ Database connections closed")
    
    # Threat operations
    async def create_threat(self, threat_data: Dict) -> str:
        """Create a new threat record"""
        async with aiosqlite.connect(self.db_path) as db:
            threat_id = f"THREAT_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{len(threat_data['source_ip'].split('.'))}"
            
            await db.execute("""
                INSERT INTO threats (
                    threat_id, threat_type, source_ip, dest_ip, source_port, dest_port,
                    confidence, anomaly_score, risk_score, description, indicators
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                threat_id,
                threat_data['threat_type'],
                threat_data['source_ip'],
                threat_data['dest_ip'],
                threat_data.get('source_port'),
                threat_data.get('dest_port'),
                threat_data['confidence'],
                threat_data['anomaly_score'],
                threat_data['risk_score'],
                threat_data.get('description', ''),
                json.dumps(threat_data.get('indicators', []))
            ))
            
            await db.commit()
            await self._log_audit("threat_created", "threat", threat_id, threat_data)
            return threat_id
    
    async def get_threats(self, limit: int = 100, status: str = None) -> List[Dict]:
        """Get threats with optional status filter"""
        async with aiosqlite.connect(self.db_path) as db:
            query = "SELECT * FROM threats"
            params = []
            
            if status:
                query += " WHERE status = ?"
                params.append(status)
            
            query += " ORDER BY detected_at DESC LIMIT ?"
            params.append(limit)
            
            cursor = await db.execute(query, params)
            rows = await cursor.fetchall()
            
            threats = []
            for row in rows:
                threat = dict(row)
                threat['indicators'] = json.loads(threat['indicators'] or '[]')
                threats.append(threat)
            
            return threats
    
    async def get_threat(self, threat_id: str) -> Optional[Dict]:
        """Get specific threat by ID"""
        async with aiosqlite.connect(self.db_path) as db:
            cursor = await db.execute("SELECT * FROM threats WHERE threat_id = ?", (threat_id,))
            row = await cursor.fetchone()
            
            if row:
                threat = dict(row)
                threat['indicators'] = json.loads(threat['indicators'] or '[]')
                return threat
            return None
    
    # Prevention operations
    async def create_prevention_action(self, action_data: Dict) -> str:
        """Create a prevention action"""
        async with aiosqlite.connect(self.db_path) as db:
            action_id = f"ACTION_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{len(action_data['target_ip'].split('.'))}"
            
            await db.execute("""
                INSERT INTO prevention_actions (
                    action_id, threat_id, action_type, target_ip, target_port,
                    status, reason, details, executed_at, expires_at, created_by
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                action_id,
                action_data.get('threat_id'),
                action_data['action_type'],
                action_data['target_ip'],
                action_data.get('target_port'),
                action_data.get('status', 'pending'),
                action_data['reason'],
                json.dumps(action_data.get('details', {})),
                action_data.get('executed_at'),
                action_data.get('expires_at'),
                action_data.get('created_by', 'system')
            ))
            
            await db.commit()
            await self._log_audit("prevention_created", "prevention_action", action_id, action_data)
            return action_id
    
    async def get_prevention_actions(self, limit: int = 100, status: str = None) -> List[Dict]:
        """Get prevention actions"""
        async with aiosqlite.connect(self.db_path) as db:
            query = "SELECT * FROM prevention_actions"
            params = []
            
            if status:
                query += " WHERE status = ?"
                params.append(status)
            
            query += " ORDER BY created_at DESC LIMIT ?"
            params.append(limit)
            
            cursor = await db.execute(query, params)
            rows = await cursor.fetchall()
            
            actions = []
            for row in rows:
                action = dict(row)
                action['details'] = json.loads(action['details'] or '{}')
                actions.append(action)
            
            return actions
    
    async def update_prevention_action(self, action_id: str, updates: Dict) -> bool:
        """Update prevention action status"""
        async with aiosqlite.connect(self.db_path) as db:
            set_clauses = []
            params = []
            
            for key, value in updates.items():
                if key != 'action_id':
                    set_clauses.append(f"{key} = ?")
                    params.append(value)
            
            if not set_clauses:
                return False
            
            params.append(action_id)
            query = f"UPDATE prevention_actions SET {', '.join(set_clauses)} WHERE action_id = ?"
            
            cursor = await db.execute(query, params)
            await db.commit()
            
            if cursor.rowcount > 0:
                await self._log_audit("prevention_updated", "prevention_action", action_id, updates)
                return True
            return False
    
    # IP reputation operations
    async def get_ip_reputation(self, ip_address: str) -> Optional[Dict]:
        """Get IP reputation data"""
        async with aiosqlite.connect(self.db_path) as db:
            cursor = await db.execute("SELECT * FROM ip_reputation WHERE ip_address = ?", (ip_address,))
            row = await cursor.fetchone()
            
            if row:
                reputation = dict(row)
                reputation['details'] = json.loads(reputation['details'] or '{}')
                return reputation
            return None
    
    async def update_ip_reputation(self, ip_address: str, reputation_score: float, details: Dict = None) -> bool:
        """Update IP reputation"""
        async with aiosqlite.connect(self.db_path) as db:
            # Check if IP exists
            cursor = await db.execute("SELECT id, threat_count FROM ip_reputation WHERE ip_address = ?", (ip_address,))
            existing = await cursor.fetchone()
            
            if existing:
                # Update existing record
                await db.execute("""
                    UPDATE ip_reputation 
                    SET reputation_score = ?, threat_count = threat_count + 1, 
                        details = ?, last_seen = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
                    WHERE ip_address = ?
                """, (reputation_score, json.dumps(details or {}), ip_address))
            else:
                # Create new record
                await db.execute("""
                    INSERT INTO ip_reputation 
                    (ip_address, reputation_score, threat_count, details, last_seen)
                    VALUES (?, ?, 1, ?, CURRENT_TIMESTAMP)
                """, (ip_address, reputation_score, json.dumps(details or {})))
            
            await db.commit()
            await self._log_audit("ip_reputation_updated", "ip", ip_address, {"reputation_score": reputation_score})
            return True
    
    # Analytics operations
    async def record_metric(self, metric_type: str, metric_value: float, metadata: Dict = None):
        """Record analytics metric"""
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute("""
                INSERT INTO analytics_metrics (metric_type, metric_value, metadata)
                VALUES (?, ?, ?)
            """, (metric_type, metric_value, json.dumps(metadata or {})))
            await db.commit()
    
    async def get_metrics(self, metric_type: str = None, hours: int = 24) -> List[Dict]:
        """Get analytics metrics"""
        async with aiosqlite.connect(self.db_path) as db:
            since_time = datetime.now() - timedelta(hours=hours)
            
            query = "SELECT * FROM analytics_metrics WHERE recorded_at >= ?"
            params = [since_time.isoformat()]
            
            if metric_type:
                query += " AND metric_type = ?"
                params.append(metric_type)
            
            query += " ORDER BY recorded_at DESC"
            
            cursor = await db.execute(query, params)
            rows = await cursor.fetchall()
            
            metrics = []
            for row in rows:
                metric = dict(row)
                metric['metadata'] = json.loads(metric['metadata'] or '{}')
                metrics.append(metric)
            
            return metrics
    
    # Audit logging
    async def _log_audit(self, action: str, resource_type: str, resource_id: str, details: Dict = None):
        """Log audit trail"""
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute("""
                INSERT INTO audit_logs (action, resource_type, resource_id, details)
                VALUES (?, ?, ?, ?)
            """, (action, resource_type, resource_id, json.dumps(details or {})))
            await db.commit()
    
    async def get_audit_logs(self, limit: int = 100) -> List[Dict]:
        """Get audit logs"""
        async with aiosqlite.connect(self.db_path) as db:
            cursor = await db.execute("""
                SELECT * FROM audit_logs 
                ORDER BY timestamp DESC 
                LIMIT ?
            """, (limit,))
            
            rows = await cursor.fetchall()
            logs = []
            for row in rows:
                log = dict(row)
                log['details'] = json.loads(log['details'] or '{}')
                logs.append(log)
            
            return logs
