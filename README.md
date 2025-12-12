# Phishing URL Detection Suite

A two-part project for phishing URL detection:

- **Flask API** (Python): Serves /predict for real-time URL risk scoring using ML models or heuristics when models are unavailable.
- **Browser Extension** (Manifest V3): Calls the API and shows risk indicators, notifications, and settings for endpoint configuration.

## Repository Layout

- Phishing_python_project/ — Flask API, feature extraction, heuristics, and supporting scripts
- browser_extension/ — Chrome/Brave/Edge extension (Manifest V3) UI + service worker
- data/ — datasets, processed splits, and feature exports
- config/ — model metadata (feature names, version info)
- preprocessing/, utils/, visualizations/ — training utilities, scalers, detectors, and analysis notebooks/assets
- models/ — drop trained model artifacts here (see API notes)

## Prerequisites

- Python 3.9+ (tested with Flask + scikit-learn + XGBoost)
- Google Chrome/Chromium-based browser for the extension
- Windows-compatible shell examples use PowerShell; adapt paths if using another shell/OS

## Quickstart: Flask API

1) Create and activate a virtual environment (recommended)

```powershell
cd d:\Phishing_python_project
python -m venv .venv
.\.venv\Scripts\activate
```

2) Install Python dependencies

```powershell
pip install -r Phishing_python_project/requirements.txt
```

3) Run the API server (CORS enabled for the extension)

```powershell
python Phishing_python_project/flask_server.py
```

- Default port: 5000
- Endpoint: `POST /predict`
- Request body:

```json
{
  "url": "https://example.com"
}
```

- Typical response:

```json
{
  "probability": 0.87,
  "label": "phishing",
  "confidence": 0.87,
  "explanation": "AI model prediction with 87.0% confidence",
  "reasons": [ ... ],
  "timestamp": "2025-12-12T00:00:00"
}
```

### Models and fallbacks

- The server attempts to load a model from (in order):
  - Phishing_python_project/lightweight_phishing_model.pkl
  - models/best_stacking_ensemble.pkl
  - models/xgboost_model.pkl
  - models/random_forest_model.pkl
  - Phishing_python_project/advanced_phishing_model.pkl
- If none are found or loading fails, the API uses heuristics (`simple_phishing_check`) plus URL feature reasoning.
- Place your trained model in one of the expected paths above. Keep the `config/model_config.json` and any scaler/feature selector files aligned with your model.

## Browser Extension (Manifest V3)

1) Open `chrome://extensions` and enable **Developer mode**.
2) Click **Load unpacked** and select the `browser_extension` folder.
3) In the extension popup → **Settings**, set the API endpoint (default `http://localhost:5000/predict`).
4) Use **Test Connection** in Settings to verify the backend.

Features: live URL capture, AI-powered scoring, color-coded risk states, high-risk notifications (>90% probability), local caching, statistics, manual re-check, and configurable thresholds.

## Data and Training Assets

- Datasets and derived splits live in `data/` (e.g., `phishing_dataset.csv`, processed CSVs, numpy exports). They are tracked by default; remove or adjust entries in `.gitignore` if you prefer to exclude large artifacts.
- Training utilities and feature engineering live in `phishing_analyzer.py`, `utils/`, and `preprocessing/`. Model fusion notebooks/scripts compare XGBoost, RandomForest, Gradient Boosting, Logistic Regression, SVM, and ensembles.

## Development Notes

- The API includes detailed logging for model loading, feature extraction, and fallbacks.
- CORS is enabled for the extension; adjust `flask_server.py` if you need stricter origins.
- For production, configure a process manager (e.g., gunicorn/uvicorn behind a reverse proxy) and secure TLS termination.

## Contributing

1) Fork and clone the repository
2) Create a branch for your change
3) Run the API locally and test the extension against it
4) Open a pull request with a clear description of changes and any model/data requirements

## License

MIT (see extension README for component-level notes)
