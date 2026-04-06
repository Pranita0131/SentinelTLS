# SentinelTLS Production Backend API Documentation

## Overview

SentinelTLS is a production-grade Security Operations Center (SOC) backend system that provides comprehensive threat detection, prevention, and analytics capabilities.

## Base URL
```
Production: https://api.sentineltls.com
Development: http://localhost:8000
```

## Authentication

All endpoints (except health check) require Bearer token authentication:
```
Authorization: Bearer <jwt_token>
```

## API Endpoints

### Detection Endpoints

#### Detect Threat
```http
POST /api/v1/detection/detect
Content-Type: application/json

Request Body:
{
  "src_ip": "192.168.1.100",
  "dst_ip": "203.0.113.45",
  "src_port": 12345,
  "dst_port": 443,
  "protocol": "tcp",
  "packet_count": 100,
  "bytes_sent": 1000000,
  "bytes_received": 50000,
  "duration": 300,
  "avg_packet_size": 10500,
  "timing_variance": 0.15
}

Response:
{
  "status": "success",
  "message": "Threat detected successfully",
  "data": {
    "threat_id": "THREAT_20261206_143000_4",
    "threat_type": "Malware C2",
    "source_ip": "192.168.1.100",
    "dest_ip": "203.0.113.45",
    "confidence": 0.85,
    "anomaly_score": 0.78,
    "risk_score": 85.5,
    "severity": "high",
    "status": "active",
    "detected_at": "2026-12-06T14:30:00Z"
  }
}
```

#### Batch Detection
```http
POST /api/v1/detection/detect/batch
Content-Type: application/json

Request Body:
[
  { "src_ip": "192.168.1.100", "dst_ip": "203.0.113.45", ... },
  { "src_ip": "192.168.1.101", "dst_ip": "203.0.113.46", ... }
]

Response:
{
  "status": "success",
  "message": "Processed 2 flows, detected 1 threats",
  "threats": [...],
  "total": 1
}
```

#### Get Threats
```http
GET /api/v1/detection/threats?limit=100&status=active&severity=high

Response:
{
  "status": "success",
  "message": "Retrieved 15 threats",
  "threats": [...],
  "total": 15
}
```

#### Get Threat Details
```http
GET /api/v1/detection/threats/{threat_id}

Response:
{
  "status": "success",
  "message": "Threat retrieved successfully",
  "data": {
    "threat_id": "THREAT_20261206_143000_4",
    "threat_type": "Malware C2",
    "source_ip": "192.168.1.100",
    "confidence": 0.85,
    "risk_score": 85.5,
    "indicators": [...],
    "metadata": {...}
  }
}
```

#### Analyze Threat
```http
GET /api/v1/detection/threats/{threat_id}/analyze

Response:
{
  "status": "success",
  "message": "Threat analysis completed",
  "analysis": {
    "threat": {...},
    "ip_reputation": {...},
    "related_threats": [...],
    "behavior_analysis": {...},
    "risk_assessment": {...},
    "recommendations": [...]
  }
}
```

#### Simulate Threat
```http
POST /api/v1/detection/simulate
Content-Type: application/json

Request Body:
{
  "threat_type": "Malware C2",
  "source_ip": "192.168.1.200",
  "confidence": 0.9
}
```

### Prevention Endpoints

#### Execute Prevention Action
```http
POST /api/v1/prevention/action
Content-Type: application/json
Authorization: Bearer <token>

Request Body:
{
  "action_type": "block_ip",
  "target_ip": "192.168.1.100",
  "reason": "Malware C2 communication detected",
  "enforcement_level": "enforced",
  "expires_at": "2026-12-06T15:30:00Z"
}

Response:
{
  "status": "success",
  "message": "✅ [ENFORCED] Blocked IP 192.168.1.100 - Malware C2 communication detected",
  "data": {
    "action_id": "ACTION_20261206_143100_4",
    "action_type": "block_ip",
    "target_ip": "192.168.1.100",
    "status": "executed",
    "reason": "Malware C2 communication detected",
    "enforcement_level": "enforced",
    "executed_at": "2026-12-06T14:31:00Z"
  }
}
```

#### Check IP Status
```http
POST /api/v1/prevention/status/check
Content-Type: application/json

Request Body:
{
  "ip_address": "192.168.1.100"
}

Response:
{
  "status": "success",
  "message": "IP status retrieved successfully",
  "ip_status": {
    "ip": "192.168.1.100",
    "status": "blocked",
    "is_blocked": true,
    "is_throttled": false,
    "is_isolated": false,
    "details": {
      "total_actions": 1,
      "active_block": {
        "action_id": "ACTION_20261206_143100_4",
        "expires_at": "2026-12-06T15:30:00Z"
      }
    },
    "reputation_score": -0.8,
    "threat_count": 3
  }
}
```

#### Get Prevention Actions
```http
GET /api/v1/prevention/actions?limit=100&status=executed

Response:
{
  "status": "success",
  "message": "Retrieved 25 prevention actions",
  "actions": [...],
  "total": 25
}
```

#### Auto-Prevent Threat
```http
POST /api/v1/prevention/auto-prevent
Content-Type: application/json

Request Body:
{
  "threat_id": "THREAT_20261206_143000_4",
  "threat_type": "Malware C2",
  "risk_score": 85.5,
  "source_ip": "192.168.1.100"
}

Response:
{
  "status": "success",
  "message": "Auto-prevention completed: 1 actions taken",
  "actions": [...]
}
```

### Status Endpoints

#### System Health
```http
GET /api/v1/status/health

Response:
{
  "status": "healthy",
  "timestamp": "2026-12-06T14:30:00Z",
  "services": {
    "database": {"healthy": true, "message": "Database connection OK"},
    "detection": {"healthy": true, "message": "Detection service operational"},
    "prevention": {"healthy": true, "message": "Prevention service operational"},
    "analytics": {"healthy": true, "message": "Analytics service operational"},
    "enforcement": {"healthy": true, "message": "Enforcement service operational"}
  },
  "summary": {
    "total_services": 5,
    "healthy_services": 5
  }
}
```

#### Real-time Metrics
```http
GET /api/v1/status/metrics

Response:
{
  "status": "success",
  "message": "Real-time metrics retrieved",
  "metrics": {
    "threats": {
      "total": 156,
      "active": 12,
      "resolved": 144,
      "by_type": {
        "Malware C2": 45,
        "Data Exfiltration": 38,
        "Ransomware": 23,
        "DDoS": 50
      },
      "average_confidence": 0.78,
      "average_risk_score": 65.5
    },
    "prevention": {
      "total_actions": 89,
      "executed": 85,
      "failed": 4,
      "by_type": {
        "block_ip": 45,
        "throttle_ip": 25,
        "isolate_host": 19
      },
      "success_rate": 95.5
    },
    "system": {
      "detection_rate": 85.2,
      "prevention_rate": 78.9,
      "false_positive_rate": 3.5
    }
  }
}
```

#### Dashboard Data
```http
GET /api/v1/status/dashboard

Response:
{
  "status": "success",
  "message": "Dashboard data retrieved",
  "dashboard": {
    "summary": {
      "overall_health": "good",
      "critical_alerts": [...],
      "top_concerns": [...]
    },
    "metrics": {...},
    "trends": {...},
    "prevention": {...}
  }
}
```

## Response Format

All API responses follow this standard format:

```json
{
  "status": "success|error",
  "message": "Human-readable message",
  "data": {...},  // Optional for single item
  "threats": [...],  // Optional for lists
  "total": 0,  // Optional for lists
  "error_id": "ERR_20261206_143000"  // Optional for errors
}
```

## Error Handling

### HTTP Status Codes
- `200` - Success
- `400` - Bad Request
- `401` - Unauthorized
- `403` - Forbidden
- `404` - Not Found
- `500` - Internal Server Error

### Error Response Format
```json
{
  "status": "error",
  "message": "Detailed error description",
  "error_id": "ERR_20261206_143000"
}
```

## Rate Limiting

- Standard endpoints: 100 requests/minute
- Detection endpoints: 1000 requests/minute
- Prevention endpoints: 500 requests/minute

## Webhooks

### Threat Detection Webhook
```json
{
  "event": "threat_detected",
  "threat": {
    "threat_id": "THREAT_20261206_143000_4",
    "threat_type": "Malware C2",
    "risk_score": 85.5,
    "source_ip": "192.168.1.100"
  },
  "timestamp": "2026-12-06T14:30:00Z"
}
```

### Prevention Action Webhook
```json
{
  "event": "prevention_executed",
  "action": {
    "action_id": "ACTION_20261206_143100_4",
    "action_type": "block_ip",
    "target_ip": "192.168.1.100",
    "status": "executed"
  },
  "timestamp": "2026-12-06T14:31:00Z"
}
```

## SDK Examples

### Python
```python
import requests
import json

# Detect threat
response = requests.post(
    "http://localhost:8000/api/v1/detection/detect",
    json={
        "src_ip": "192.168.1.100",
        "dst_ip": "203.0.113.45",
        "protocol": "tcp",
        "bytes_sent": 1000000
    },
    headers={"Authorization": "Bearer <token>"}
)

result = response.json()
if result["status"] == "success":
    threat = result["data"]
    print(f"Threat detected: {threat['threat_type']}")
```

### JavaScript
```javascript
// Check IP status
const response = await fetch('/api/v1/prevention/status/check', {
    method: 'POST',
    headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${token}`
    },
    body: JSON.stringify({
        ip_address: '192.168.1.100'
    })
});

const result = await response.json();
if (result.status === 'success') {
    console.log(`IP Status: ${result.ip_status.status}`);
}
```

## Testing

### Test Endpoints
```bash
# Health check
curl http://localhost:8000/health

# Simulate threat
curl -X POST http://localhost:8000/api/v1/detection/simulate \
  -H "Content-Type: application/json" \
  -d '{"threat_type": "Malware C2", "source_ip": "192.168.1.200"}'

# Test prevention
curl -X POST http://localhost:8000/api/v1/prevention/simulate \
  -H "Content-Type: application/json" \
  -d '{"action_type": "block_ip", "target_ip": "192.168.1.100", "reason": "Test"}'
```

## Deployment

### Environment Variables
```bash
# Database
DATABASE_URL=sqlite:///data/sentinel_tls.db

# API
API_HOST=0.0.0.0
API_PORT=8000
API_WORKERS=4

# Security
JWT_SECRET=your-production-secret-key
JWT_ALGORITHM=HS256
JWT_EXPIRATION=3600

# Logging
LOG_LEVEL=INFO
LOG_FILE=logs/sentinel_tls.log

# Detection
DETECTION_THRESHOLD=0.5
AUTO_PREVENTION_ENABLED=true
AUTO_PREVENTION_THRESHOLD=0.7

# Prevention
DEFAULT_BLOCK_DURATION=3600
ENFORCEMENT_LEVEL=enforced
```

### Docker Deployment
```dockerfile
FROM python:3.11-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .
EXPOSE 8000

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
```

## Support

For support and documentation:
- API Documentation: http://localhost:8000/docs
- Health Check: http://localhost:8000/health
- System Status: http://localhost:8000/api/v1/status/health
