module.exports = {
  apps: [
    {
      "name": "phishshield-frontend",
      "script": "npm",
      "args": "start",
      "cwd": "./",
      "env": {
        "NODE_ENV": "production",
        "PORT": 3000
      }
    },
    {
      "name": "phishshield-ml-backend",
      "script": "./ml_backend/venv/bin/python",
      "args": "-m uvicorn main:app --host 0.0.0.0 --port 8000",
      "cwd": "./ml_backend",
      "env": {
        "PYTHONPATH": "./ml_backend"
      }
    }
  ]
};