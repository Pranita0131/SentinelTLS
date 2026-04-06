# SentinelTLS Server Deployment Guide

## 🚀 Production Deployment Instructions

### 📋 Prerequisites
- Python 3.8+
- 4GB+ RAM
- 20GB+ Storage
- Linux/Windows Server
- Docker (optional)

### 🔧 Server Setup Steps

#### 1. **Backend API Server**
```bash
# Navigate to backend directory
cd SentinelTLS/backend

# Install dependencies
pip install -r requirements.txt

# Start production server
uvicorn api:app --host 0.0.0.0 --port 8000 --workers 4

# Or using Docker
docker build -t sentineltls-backend .
docker run -p 8000:8000 sentineltls-backend
```

#### 2. **Frontend Dashboard Server**
```bash
# Navigate to frontend directory
cd SentinelTLS/frontend

# Install dependencies
pip install -r requirements.txt

# Start production dashboard
streamlit run dashboard.py --server.port 8501 --server.address 0.0.0.0 --server.headless true

# Or using Docker
docker build -t sentineltls-frontend .
docker run -p 8501:8501 sentineltls-frontend
```

### 🌐 Access URLs
- **Backend API**: http://your-server-ip:8000
- **Frontend Dashboard**: http://your-server-ip:8501
- **API Documentation**: http://your-server-ip:8000/docs

### 🔒 Security Configuration
- Configure firewall rules for ports 8000 and 8501
- Set up SSL certificates for HTTPS
- Configure authentication if needed
- Set up monitoring and logging

### 📊 System Requirements
- **Minimum**: 2 CPU cores, 4GB RAM, 20GB storage
- **Recommended**: 4 CPU cores, 8GB RAM, 50GB storage
- **Network**: Stable internet connection for threat intelligence

### 🔄 Maintenance
- Regular database backups
- Log rotation and monitoring
- Security updates
- Performance monitoring

## 🐳 Docker Deployment (Recommended)

### Docker Compose Setup
```yaml
version: '3.8'
services:
  backend:
    build: ./backend
    ports:
      - "8000:8000"
    environment:
      - ENV=production
    volumes:
      - ./data:/app/data
      - ./logs:/app/logs

  frontend:
    build: ./frontend
    ports:
      - "8501:8501"
    depends_on:
      - backend
    environment:
      - API_URL=http://backend:8000
```

### Commands
```bash
# Start all services
docker-compose up -d

# View logs
docker-compose logs -f

# Stop services
docker-compose down
```

## 🚨 Production Checklist
- [ ] Server resources allocated
- [ ] Dependencies installed
- [ ] Firewall configured
- [ ] SSL certificates installed
- [ ] Monitoring setup
- [ ] Backup strategy configured
- [ ] Load testing completed
- [ ] Security audit performed

## 📞 Support
For deployment issues, check logs at:
- Backend: `logs/backend.log`
- Frontend: Streamlit console output
- System: `/var/log/sentineltls/`
