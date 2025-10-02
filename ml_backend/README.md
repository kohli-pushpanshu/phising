# PhishShield ML Backend
# Advanced Multi-Modal Phishing Detection System

This Python backend implements the core ML components for PhishShield:

## Components
- **BERT-based NLP Analysis**: Semantic text analysis using transformers
- **CNN Visual Analysis**: DOM structure and webpage pattern analysis  
- **GNN Domain Analysis**: Graph-based domain relationship mapping
- **Threat Intelligence**: Real-time IOC integration
- **Ensemble Pipeline**: Combined ML predictions with explainability

## Setup
```bash
cd ml_backend
python -m venv venv
venv\Scripts\activate  # Windows
source venv/bin/activate  # Linux/Mac
pip install -r requirements.txt
```

## Run
```bash
uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

## API Endpoints
- `POST /analyze/text` - BERT text analysis
- `POST /analyze/visual` - CNN visual analysis
- `POST /analyze/domain` - GNN domain analysis
- `POST /analyze/comprehensive` - Full multi-modal analysis
- `GET /health` - Health check