#!/bin/bash

# PhishShield Quick Deploy Script
echo "🛡️ PhishShield Deployment Script"
echo "=================================="

# Check if Docker is installed
if ! command -v docker &> /dev/null; then
    echo "❌ Docker is not installed. Please install Docker first."
    exit 1
fi

# Check if Docker Compose is installed
if ! command -v docker-compose &> /dev/null; then
    echo "❌ Docker Compose is not installed. Please install Docker Compose first."
    exit 1
fi

echo "✅ Docker and Docker Compose are installed"

# Create .env file if it doesn't exist
if [ ! -f .env ]; then
    echo "📝 Creating .env file..."
    cat > .env << EOF
DATABASE_URL=postgresql://phishshield:secure_password_change_this@postgres:5432/phishshield
ML_BACKEND_URL=http://localhost:8000
NEXTAUTH_URL=http://localhost:3000
NEXTAUTH_SECRET=$(openssl rand -base64 32)
EOF
    echo "✅ .env file created"
else
    echo "✅ .env file already exists"
fi

# Build and start services
echo "🏗️ Building and starting PhishShield services..."
docker-compose up --build -d

# Wait for services to start
echo "⏳ Waiting for services to start..."
sleep 30

# Check service status
echo "🔍 Checking service status..."
docker-compose ps

# Run database migrations
echo "🗄️ Running database migrations..."
docker-compose exec frontend npx prisma db push

echo ""
echo "🎉 PhishShield deployment complete!"
echo ""
echo "📊 Service URLs:"
echo "   Frontend:   http://localhost:3000"
echo "   ML Backend: http://localhost:8000"
echo "   API Docs:   http://localhost:8000/docs"
echo ""
echo "🔧 Management Commands:"
echo "   View logs:  docker-compose logs -f"
echo "   Stop:       docker-compose down"
echo "   Restart:    docker-compose restart"
echo ""
echo "🌐 Browser Extension:"
echo "   Load the 'browser-extension' folder in Chrome Developer Mode"
echo ""