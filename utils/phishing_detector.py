
import joblib
import pandas as pd
import numpy as np
import json
from urllib.parse import urlparse
import warnings
warnings.filterwarnings('ignore')

class PhishingDetector:
    def __init__(self, model_path='models/best_stacking_ensemble.pkl'):
        self.model = joblib.load(model_path)
        self.scaler = joblib.load('preprocessing/standard_scaler.pkl')

        with open('config/model_config.json', 'r') as f:
            config = json.load(f)
            self.feature_names = config['feature_names']

    def predict_phishing(self, url, html=None):
        # Simplified feature extraction for deployment
        features = self._extract_basic_features(url)
        feature_df = pd.DataFrame([features])
        feature_df = feature_df.reindex(columns=self.feature_names, fill_value=0.0)

        features_scaled = self.scaler.transform(feature_df)
        prediction = self.model.predict(features_scaled)[0]
        probabilities = self.model.predict_proba(features_scaled)[0]

        return {
            'prediction': 'Phishing' if prediction == 1 else 'Legitimate',
            'phishing_probability': float(probabilities[1]),
            'legitimate_probability': float(probabilities[0]),
            'confidence': float(max(probabilities))
        }

    def _extract_basic_features(self, url):
        # Basic feature extraction (simplified for deployment)
        parsed = urlparse(url)
        features = {}

        # Basic URL features
        features['url_length'] = len(url)
        features['domain_length'] = len(parsed.netloc)
        features['path_length'] = len(parsed.path)
        features['dot_count'] = url.count('.')
        features['hyphen_count'] = url.count('-')

        # Fill remaining features with defaults
        for name in self.feature_names:
            if name not in features:
                features[name] = 0.0

        return features

# Usage example:
# detector = PhishingDetector()
# result = detector.predict_phishing('http://suspicious-site.com')
