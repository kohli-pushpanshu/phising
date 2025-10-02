@echo off
echo 🛡️ PhishShield Windows Deployment Script
echo ==========================================

REM Check if Docker is running
docker --version >nul 2>&1
if %errorlevel% neq 0 (
    echo ❌ Docker is not installed or not running. Please install Docker Desktop first.
    pause
    exit /b 1
)

echo ✅ Docker is installed and running

REM Create .env file if it doesn't exist
if not exist .env (
    echo 📝 Creating .env file...
    (
        echo DATABASE_URL=postgresql://phishshield:secure_password_change_this@postgres:5432/phishshield
        echo ML_BACKEND_URL=http://localhost:8000
        echo NEXTAUTH_URL=http://localhost:3000
        echo NEXTAUTH_SECRET=change_this_to_secure_random_string
    ) > .env
    echo ✅ .env file created
) else (
    echo ✅ .env file already exists
)

REM Build and start services
echo 🏗️ Building and starting PhishShield services...
docker-compose up --build -d

REM Wait for services to start
echo ⏳ Waiting for services to start...
timeout /t 30 /nobreak >nul

REM Check service status
echo 🔍 Checking service status...
docker-compose ps

echo.
echo 🎉 PhishShield deployment complete!
echo.
echo 📊 Service URLs:
echo    Frontend:   http://localhost:3000
echo    ML Backend: http://localhost:8000
echo    API Docs:   http://localhost:8000/docs
echo.
echo 🔧 Management Commands:
echo    View logs:  docker-compose logs -f
echo    Stop:       docker-compose down
echo    Restart:    docker-compose restart
echo.
echo 🌐 Browser Extension:
echo    Load the 'browser-extension' folder in Chrome Developer Mode
echo.
pause