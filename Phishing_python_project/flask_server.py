from flask import Flask, request, jsonify
from flask_cors import CORS
import logging
import pickle
import os
import sys
from datetime import datetime

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

app = Flask(__name__)
CORS(app)  # Enable CORS for browser extension

# Global model variable
model = None
analyzer = None
scaler = None
feature_selector = None
feature_names = None

def load_model():
    """Load the trained phishing detection model"""
    global model, analyzer, scaler, feature_selector, feature_names
    
    # Get the directory where this script is located
    script_dir = os.path.dirname(os.path.abspath(__file__))
    
    # Try multiple model files in order of preference
    model_paths = [
        os.path.join(script_dir, 'lightweight_phishing_model.pkl'),
        os.path.join(script_dir, '../models/best_stacking_ensemble.pkl'),
        os.path.join(script_dir, '../models/xgboost_model.pkl'),
        os.path.join(script_dir, '../models/random_forest_model.pkl'),
        os.path.join(script_dir, 'advanced_phishing_model.pkl')
    ]
    
    for model_path in model_paths:
        try:
            logging.info(f"🔍 Checking for model at: {model_path}")
            if os.path.exists(model_path):
                logging.info(f"📂 Found model file at: {model_path}")
                with open(model_path, 'rb') as f:
                    loaded_data = pickle.load(f)
                
                # Check if it's a dict with 'model' key or direct model
                if isinstance(loaded_data, dict) and 'model' in loaded_data:
                    model = loaded_data['model']
                    scaler = loaded_data.get('scaler')
                    feature_selector = loaded_data.get('feature_selector')
                    feature_names = loaded_data.get('feature_names')
                    logging.info(f"✅ Successfully loaded model from {model_path} (extracted from dict)")
                    logging.info(f"Model type after loading: {type(model)}")
                    logging.info(f"Model has predict_proba: {hasattr(model, 'predict_proba')}")
                    logging.info(f"Scaler available: {scaler is not None}")
                    logging.info(f"Feature selector available: {feature_selector is not None}")
                    logging.info(f"Feature names available: {feature_names is not None}")
                elif hasattr(loaded_data, 'predict_proba'):
                    model = loaded_data
                    logging.info(f"✅ Successfully loaded model from {model_path}")
                else:
                    logging.warning(f"⚠️ {model_path} doesn't contain a valid model")
                    continue
                    
                break
        except Exception as e:
            logging.warning(f"Could not load {model_path}: {e}")
            continue
    
    if model is None:
        logging.warning("⚠️ No model loaded - using heuristic detection")
    
    # Try to load analyzer if available
    try:
        from phishing_analyzer import URLAnalyzer
        analyzer = URLAnalyzer()
        logging.info("URL Analyzer loaded successfully")
    except Exception as e:
        logging.warning(f"Could not load URL Analyzer: {e}")
        analyzer = None

@app.route('/predict', methods=['POST'])
def predict():
    """
    Predict if a URL is phishing or legitimate
    
    Expected JSON body:
    {
        "url": "https://example.com"
    }
    +6
    Returns:
    {
        "probability": 0.87,
        "label": "phishing",
        "explanation": "Model-based prediction"
    }
    """
    try:
        # Get request data
        data = request.get_json()
        
        if not data or 'url' not in data:
            return jsonify({
                'error': 'Missing URL parameter',
                'probability': 0.5,
                'label': 'unknown',
                'explanation': 'Invalid request format'
            }), 400
        
        url = data['url']
        logging.info(f"Received prediction request for URL: {url}")
        logging.info(f"Model loaded: {model is not None}")
        logging.info(f"Model type: {type(model)}")
        
        # If model is not loaded, use heuristic detection
        if model is None:
            # Simple heuristic-based detection
            probability = simple_phishing_check(url)
            label = 'phishing' if probability > 0.5 else 'legit'
            
            # Generate reasons for heuristic detection
            reasons = analyze_phishing_indicators(url, extract_simple_features(url), probability)
            
            return jsonify({
                'probability': probability,
                'label': label,
                'explanation': 'Smart pattern-based analysis (ML model training in progress)',
                'reasons': reasons,
                'timestamp': datetime.now().isoformat()
            })
        
        # Use the actual model for prediction
        try:
            # Extract basic features from URL without dependencies
            features = extract_simple_features(url)
            logging.info(f"Extracted {len(features)} features")
            
            # Try to use the model
            try:
                # Apply feature selection if available
                if feature_selector is not None:
                    import numpy as np
                    features_array = np.array(features).reshape(1, -1)
                    # Feature selection BEFORE scaling
                    features_selected = feature_selector.transform(features_array)
                    logging.info(f"After feature selection: {features_selected.shape[1]} features")
                    if scaler is not None:
                        features_selected = scaler.transform(features_selected)
                        logging.info(f"Features scaled")
                    probability = model.predict_proba(features_selected)[0][1]
                else:
                    # Direct prediction
                    logging.info(f"Attempting model prediction with shape: {len(features)} features")
                    probability = model.predict_proba([features])[0][1]  # Probability of phishing
                    
                explanation_source = 'AI model'
                logging.info(f"✅ AI model prediction successful: {probability:.3f}")
            except Exception as model_error:
                logging.error(f"❌ Model prediction failed: {model_error}")
                logging.error(f"Features shape: {len(features)}, Model type: {type(model)}")
                import traceback
                logging.error(f"Traceback: {traceback.format_exc()}")
                # Fallback to heuristic
                probability = simple_phishing_check(url)
                explanation_source = 'Smart pattern analysis'
            
            label = 'phishing' if probability > 0.5 else 'legit'
            confidence = probability if probability > 0.5 else (1 - probability)
            
            # Generate detailed reasons for phishing detection
            reasons = analyze_phishing_indicators(url, features, probability)
            
            response = {
                'probability': float(probability),
                'label': label,
                'confidence': float(confidence),
                'explanation': f'{explanation_source} prediction with {confidence*100:.1f}% confidence',
                'reasons': reasons,
                'timestamp': datetime.now().isoformat(),
                'url': url
            }
            
            logging.info(f"Prediction: {label} ({probability:.3f})")
            logging.info(f"Reasons: {len(reasons)} indicators found")
            return jsonify(response)
            
        except Exception as e:
            logging.error(f"Model prediction error: {e}")
            # Fallback to heuristic
            probability = simple_phishing_check(url)
            label = 'phishing' if probability > 0.5 else 'legit'
            
            # Generate reasons for heuristic detection
            reasons = analyze_phishing_indicators(url, extract_simple_features(url), probability)
            
            return jsonify({
                'probability': probability,
                'label': label,
                'explanation': f'Heuristic fallback (model error: {str(e)})',
                'reasons': reasons,
                'timestamp': datetime.now().isoformat()
            })
        
    except Exception as e:
        logging.error(f"Request processing error: {e}")
        return jsonify({
            'error': str(e),
            'probability': 0.5,
            'label': 'error',
            'explanation': 'Server error during prediction'
        }), 500

def extract_simple_features(url):
    """
    Extract 23 features that match the model's training data
    """
    import re
    from urllib.parse import urlparse
    
    try:
        parsed = urlparse(url)
        domain = parsed.netloc
        path = parsed.path
        
        features = []
        
        # 1. url_length
        features.append(len(url))
        
        # 2. domain_length
        features.append(len(domain))
        
        # 3. path_length
        features.append(len(path))
        
        # 4. has_https
        features.append(1 if parsed.scheme == 'https' else 0)
        
        # 5. has_www
        features.append(1 if 'www.' in domain.lower() else 0)
        
        # 6. num_dots
        features.append(url.count('.'))
        
        # 7. num_dashes
        features.append(url.count('-'))
        
        # 8. num_slashes
        features.append(url.count('/'))
        
        # 9. num_question_marks
        features.append(url.count('?'))
        
        # 10. num_equal_signs
        features.append(url.count('='))
        
        # 11. num_at_symbols
        features.append(url.count('@'))
        
        # 12. num_percentages
        features.append(url.count('%'))
        
        # 13. num_digits
        features.append(sum(c.isdigit() for c in url))
        
        # 14. num_letters
        features.append(sum(c.isalpha() for c in url))
        
        # 15. num_special_chars
        special_chars = sum(1 for c in url if not c.isalnum() and c not in '.-:/')
        features.append(special_chars)
        
        # 16. domain_with_digits
        features.append(1 if any(c.isdigit() for c in domain) else 0)
        
        # 17. domain_with_dashes
        features.append(1 if '-' in domain else 0)
        
        # 18. has_ip
        ip_pattern = re.compile(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}')
        features.append(1 if ip_pattern.search(domain) else 0)
        
        # 19. uses_shortening_service
        shortening_services = ['bit.ly', 'goo.gl', 'tinyurl', 't.co', 'ow.ly']
        features.append(1 if any(service in domain.lower() for service in shortening_services) else 0)
        
        # 20. has_suspicious_tld
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top']
        features.append(1 if any(url.lower().endswith(tld) for tld in suspicious_tlds) else 0)
        
        # 21. special_char_ratio
        total_chars = len(url)
        features.append(special_chars / total_chars if total_chars > 0 else 0)
        
        # 22. digit_ratio
        num_digits = sum(c.isdigit() for c in url)
        features.append(num_digits / total_chars if total_chars > 0 else 0)
        
        # 23. letter_ratio
        num_letters = sum(c.isalpha() for c in url)
        features.append(num_letters / total_chars if total_chars > 0 else 0)
        
        return features
        
    except Exception as e:
        logging.error(f"Feature extraction error: {e}")
        # Return default features
        return [0] * 23

def simple_phishing_check(url):
    """
    Simple heuristic-based phishing detection
    Returns probability score between 0 and 1
    """
    score = 0.0
    suspicious_count = 0
    
    url_lower = url.lower()
    
    # Check for suspicious keywords
    phishing_keywords = [
        'login', 'signin', 'account', 'verify', 'secure', 'update',
        'confirm', 'banking', 'paypal', 'amazon', 'apple', 'microsoft',
        'password', 'suspend', 'limited', 'unusual', 'click', 'verify'
    ]
    
    for keyword in phishing_keywords:
        if keyword in url_lower:
            suspicious_count += 1
    
    # Check for IP address in URL
    if any(char.isdigit() for char in url.split('/')[2] if '/' in url):
        suspicious_count += 2
    
    # Check for excessive subdomains
    if url.count('.') > 3:
        suspicious_count += 1
    
    # Check for suspicious TLDs
    suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top']
    if any(url.endswith(tld) for tld in suspicious_tlds):
        suspicious_count += 2
    
    # Check for @ symbol (credential phishing)
    if '@' in url:
        suspicious_count += 3
    
    # Check for URL shorteners
    url_shorteners = ['bit.ly', 'tinyurl', 'goo.gl', 't.co', 'ow.ly']
    if any(shortener in url_lower for shortener in url_shorteners):
        suspicious_count += 1
    
    # Check for HTTPS (lack of it is suspicious)
    if not url.startswith('https://'):
        suspicious_count += 1
    
    # Calculate probability (normalize to 0-1)
    score = min(suspicious_count / 10.0, 0.95)
    
    return score

def analyze_phishing_indicators(url, features, probability):
    """
    Analyze URL features and generate human-readable reasons for phishing detection
    
    Features order:
    0: url_length, 1: domain_length, 2: path_length, 3: has_https, 4: has_www,
    5: num_dots, 6: num_dashes, 7: num_slashes, 8: num_question_marks, 9: num_equal_signs,
    10: num_at_symbols, 11: num_percentages, 12: num_digits, 13: num_letters, 14: num_special_chars,
    15: domain_with_digits, 16: domain_with_dashes, 17: has_ip, 18: uses_shortening_service,
    19: has_suspicious_tld, 20: special_char_ratio, 21: digit_ratio, 22: letter_ratio
    """
    reasons = []
    
    try:
        from urllib.parse import urlparse
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        
        # Only show reasons if phishing probability is high
        if probability < 0.5:
            return [{"indicator": "Legitimate Website", "description": "This URL appears to be safe based on multiple security checks."}]
        
        # Feature-based analysis
        # 1. Check URL length (feature 0)
        if features[0] > 75:
            reasons.append({
                "indicator": "Suspicious URL Length",
                "description": f"URL is unusually long ({int(features[0])} characters), which is common in phishing attempts to hide the real destination."
            })
        
        # 2. Check HTTPS (feature 3)
        if features[3] == 0:
            reasons.append({
                "indicator": "Missing HTTPS Security",
                "description": "Website does not use secure HTTPS protocol, making it vulnerable to data interception."
            })
        
        # 3. Check IP address in domain (feature 17)
        if features[17] == 1:
            reasons.append({
                "indicator": "IP Address in URL",
                "description": "Uses raw IP address instead of a domain name - a strong indicator of phishing."
            })
        
        # 4. Check suspicious TLD (feature 19)
        if features[19] == 1:
            reasons.append({
                "indicator": "Suspicious Domain Extension",
                "description": "Uses a TLD commonly associated with phishing (.tk, .ml, .xyz, etc.)."
            })
        
        # 5. Check URL shortening service (feature 18)
        if features[18] == 1:
            reasons.append({
                "indicator": "URL Shortening Service",
                "description": "Uses a URL shortener which can hide the true destination of the link."
            })
        
        # 6. Check @ symbol (feature 10)
        if features[10] > 0:
            reasons.append({
                "indicator": "@ Symbol Detected",
                "description": "Contains '@' symbol which can be used to redirect to malicious sites."
            })
        
        # 7. Check excessive subdomains (feature 5)
        if features[5] > 4:
            reasons.append({
                "indicator": "Multiple Subdomains",
                "description": f"Contains {int(features[5])} dots indicating excessive subdomains - often used to mimic legitimate sites."
            })
        
        # 8. Check digits in domain (feature 15)
        if features[15] == 1 and features[12] > 3:
            reasons.append({
                "indicator": "Numbers in Domain Name",
                "description": "Domain contains multiple digits, which is unusual for legitimate businesses."
            })
        
        # 9. Check special character ratio (feature 20)
        if features[20] > 0.15:
            reasons.append({
                "indicator": "High Special Character Usage",
                "description": f"URL contains {int(features[20]*100)}% special characters - abnormally high."
            })
        
        # 10. Check for suspicious patterns in domain
        suspicious_keywords = ['login', 'verify', 'account', 'secure', 'update', 'confirm', 
                              'banking', 'paypal', 'amazon', 'microsoft', 'apple', 'signin']
        found_keywords = [kw for kw in suspicious_keywords if kw in url.lower()]
        if found_keywords:
            reasons.append({
                "indicator": "Suspicious Keywords",
                "description": f"Contains phishing-related terms: {', '.join(found_keywords[:3])}"
            })
        
        # 11. Check for brand impersonation
        common_brands = ['google', 'facebook', 'amazon', 'paypal', 'microsoft', 'apple', 
                        'netflix', 'instagram', 'twitter', 'linkedin', 'bank']
        for brand in common_brands:
            if brand in domain and not domain.startswith(brand) and not domain.startswith(f'www.{brand}'):
                reasons.append({
                    "indicator": "Brand Impersonation Attempt",
                    "description": f"Domain contains '{brand}' but is not the official {brand.title()} website."
                })
                break
        
        # 12. Check excessive dashes (feature 6)
        if features[6] > 3:
            reasons.append({
                "indicator": "Multiple Hyphens",
                "description": f"Contains {int(features[6])} hyphens - often used to create deceptive domain names."
            })
        
        # If no specific reasons found but still phishing
        if len(reasons) == 0:
            reasons.append({
                "indicator": "AI Pattern Recognition",
                "description": f"Machine learning model detected suspicious patterns similar to known phishing sites (confidence: {probability*100:.1f}%)."
            })
        
    except Exception as e:
        logging.error(f"Error analyzing phishing indicators: {e}")
        reasons.append({
            "indicator": "AI Detection",
            "description": f"Classified as phishing with {probability*100:.1f}% confidence based on advanced pattern analysis."
        })
    
    return reasons[:6]  # Return top 6 reasons

@app.route('/health', methods=['GET'])
def health():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'model_loaded': model is not None,
        'analyzer_loaded': analyzer is not None,
        'timestamp': datetime.now().isoformat()
    })

@app.route('/', methods=['GET'])
def index():
    """Root endpoint"""
    return jsonify({
        'message': 'Phishing Detection API',
        'version': '1.0.0',
        'endpoints': {
            '/predict': 'POST - Predict if URL is phishing',
            '/health': 'GET - Health check'
        }
    })

if __name__ == '__main__':
    logging.info("Starting Phishing Detection Flask Server...")
    
    # Load the model
    load_model()
    
    # Start Flask server
    logging.info("Server running on http://localhost:5000")
    logging.info("Press Ctrl+C to stop")
    
    app.run(
        host='0.0.0.0',
        port=5000,
        debug=False,
        threaded=True
    )
