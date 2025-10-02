# 🚀 PhishShield Deployment Guide

## 📋 Deployment Options

### Option 1: Local Development/Testing (Current Setup)
- ✅ Currently Running
- Frontend: http://localhost:3004
- ML Backend: http://localhost:8000
- Browser Extension: Load unpacked in Chrome

### Option 2: Cloud Deployment (Recommended for Production)
### Option 3: Docker Deployment (Containerized)
### Option 4: Self-Hosted Server

---

## 🌐 Option 1: Current Local Setup (Already Working)

### Status Check:
```bash
# Frontend (Next.js) - Port 3004
http://localhost:3004

# ML Backend (FastAPI) - Port 8000  
http://localhost:8000

# Database (PostgreSQL) - Configure in .env
# Browser Extension - Chrome Developer Mode
```

### To Access:
1. **Web Interface**: Open http://localhost:3004
2. **API Documentation**: Open http://localhost:8000/docs
3. **Browser Extension**: Load `browser-extension` folder in Chrome

---

## 🌟 Option 2: Cloud Deployment (Production Ready)

### A. Vercel + Railway (Recommended)

#### Frontend (Vercel):
```bash
# 1. Install Vercel CLI
npm i -g vercel

# 2. Deploy frontend
cd phishshield_prisma_ts
vercel

# 3. Set environment variables in Vercel dashboard:
DATABASE_URL=your_railway_postgres_url
ML_BACKEND_URL=your_railway_ml_backend_url
```

#### ML Backend (Railway):
```bash
# 1. Create railway.json
{
  "build": {
    "builder": "nixpacks"
  },
  "deploy": {
    "startCommand": "cd ml_backend && python -m uvicorn main:app --host 0.0.0.0 --port $PORT"
  }
}

# 2. Deploy to Railway
railway login
railway init
railway up
```

#### Database (Railway PostgreSQL):
```bash
# 1. Add PostgreSQL service in Railway
railway add postgresql

# 2. Get connection string
railway variables
```

### B. AWS Deployment

#### Frontend (AWS Amplify):
```bash
# 1. Install AWS Amplify CLI
npm install -g @aws-amplify/cli

# 2. Configure and deploy
amplify init
amplify add hosting
amplify publish
```

#### ML Backend (AWS ECS/Fargate):
```dockerfile
# Dockerfile for ML Backend
FROM python:3.11-slim

WORKDIR /app
COPY ml_backend/ .
COPY requirements.txt .

RUN pip install -r requirements.txt
RUN python -m spacy download en_core_web_sm

EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
```

---

## 🐳 Option 3: Docker Deployment

### Complete Docker Setup:

#### 1. Create docker-compose.yml:
```yaml
version: '3.8'

services:
  # PostgreSQL Database
  postgres:
    image: postgres:15
    environment:
      POSTGRES_DB: phishshield
      POSTGRES_USER: phishshield
      POSTGRES_PASSWORD: secure_password
    volumes:
      - postgres_data:/var/lib/postgresql/data
    ports:
      - "5432:5432"

  # ML Backend (FastAPI)
  ml-backend:
    build: 
      context: .
      dockerfile: ml_backend/Dockerfile
    ports:
      - "8000:8000"
    environment:
      - DATABASE_URL=postgresql://phishshield:secure_password@postgres:5432/phishshield
    depends_on:
      - postgres
    volumes:
      - ./ml_backend:/app

  # Frontend (Next.js)
  frontend:
    build:
      context: .
      dockerfile: Dockerfile.frontend
    ports:
      - "3000:3000"
    environment:
      - ML_BACKEND_URL=http://ml-backend:8000
      - DATABASE_URL=postgresql://phishshield:secure_password@postgres:5432/phishshield
    depends_on:
      - ml-backend
      - postgres

  # Redis (Optional - for caching)
  redis:
    image: redis:7
    ports:
      - "6379:6379"

volumes:
  postgres_data:
```

#### 2. ML Backend Dockerfile:
```dockerfile
FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    g++ \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements and install Python dependencies
COPY ml_backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Download spaCy model
RUN python -m spacy download en_core_web_sm

# Copy application code
COPY ml_backend/ .

EXPOSE 8000

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
```

#### 3. Frontend Dockerfile:
```dockerfile
FROM node:18-alpine

WORKDIR /app

# Copy package files
COPY package*.json ./
RUN npm ci --only=production

# Copy source code
COPY . .

# Build the application
RUN npm run build

EXPOSE 3000

CMD ["npm", "start"]
```

#### 4. Deploy with Docker:
```bash
# Build and run all services
docker-compose up --build

# Run in background
docker-compose up -d
```

---

## 🖥️ Option 4: Self-Hosted Server (VPS/Dedicated)

### Using Ubuntu Server:

#### 1. Server Setup:
```bash
# Update system
sudo apt update && sudo apt upgrade -y

# Install dependencies
sudo apt install -y python3 python3-pip nodejs npm postgresql nginx

# Install PM2 for process management
sudo npm install -g pm2
```

#### 2. Database Setup:
```bash
# Configure PostgreSQL
sudo -u postgres psql
CREATE DATABASE phishshield;
CREATE USER phishshield WITH PASSWORD 'secure_password';
GRANT ALL PRIVILEGES ON DATABASE phishshield TO phishshield;
\q
```

#### 3. Deploy Application:
```bash
# Clone your repository
git clone your-repo-url
cd phishshield_prisma_ts

# Setup ML Backend
cd ml_backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python -m spacy download en_core_web_sm

# Setup Frontend
cd ..
npm install
npm run build

# Start services with PM2
pm2 start ecosystem.config.js
```

#### 4. Nginx Configuration:
```nginx
server {
    listen 80;
    server_name your-domain.com;

    # Frontend
    location / {
        proxy_pass http://localhost:3000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection 'upgrade';
        proxy_set_header Host $host;
    }

    # ML Backend API
    location /api/ml/ {
        proxy_pass http://localhost:8000/;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
    }
}
```

---

## 🔧 Pre-Deployment Configuration

### 1. Environment Variables (.env):
```bash
# Database
DATABASE_URL="postgresql://username:password@host:5432/phishshield"

# ML Backend
ML_BACKEND_URL="http://localhost:8000"  # Update for production

# Security
NEXTAUTH_SECRET="your-secret-key"
NEXTAUTH_URL="http://localhost:3000"    # Update for production

# Optional: External APIs
VIRUSTOTAL_API_KEY="your-api-key"
SHODAN_API_KEY="your-api-key"
```

### 2. Production Optimizations:
```bash
# Frontend optimizations
npm run build

# ML Backend optimizations
pip install gunicorn
gunicorn -w 4 -k uvicorn.workers.UvicornWorker main:app
```

### 3. Security Configuration:
```bash
# SSL Certificate (Let's Encrypt)
sudo certbot --nginx -d your-domain.com

# Firewall rules
sudo ufw allow 22    # SSH
sudo ufw allow 80    # HTTP
sudo ufw allow 443   # HTTPS
sudo ufw enable
```

---

## 🎯 Quick Start Recommendations

### For Development/Testing:
✅ **Current Local Setup** - Already working!

### For Small Production:
🌟 **Vercel + Railway** - Easy, fast, affordable

### For Enterprise:
🏢 **AWS/GCP/Azure** - Scalable, professional

### For Complete Control:
🖥️ **Self-Hosted VPS** - Full customization

---

## 📊 Deployment Checklist

### Pre-Deployment:
- [ ] Set up production database
- [ ] Configure environment variables
- [ ] Update API URLs for production
- [ ] Test ML backend endpoints
- [ ] Verify browser extension functionality

### Post-Deployment:
- [ ] SSL certificate configuration
- [ ] Domain DNS configuration
- [ ] Performance monitoring setup
- [ ] Error logging configuration
- [ ] Backup strategy implementation

### Browser Extension Distribution:
- [ ] Chrome Web Store submission
- [ ] Firefox Add-ons submission
- [ ] Edge Add-ons submission

---

## 🚀 Next Steps

1. **Choose your deployment option** based on needs
2. **Set up environment variables** for production
3. **Test the deployment** thoroughly
4. **Configure monitoring** and logging
5. **Submit browser extension** to web stores

Would you like me to help you with a specific deployment option?