import re
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier

class PhishingDetector:
    def __init__(self):
        self.vectorizer = TfidfVectorizer(tokenizer=self._tokenize_url, token_pattern=None)
        self.model = RandomForestClassifier(n_estimators=100, random_state=42)
        self.is_trained = False

    def _tokenize_url(self, text):
        tokens = re.split(r'[/.\-?=&_]', text)
        return [t for t in tokens if t]

    def train_baseline(self, texts, labels):
        X = self.vectorizer.fit_transform(texts)
        self.model.fit(X, labels)
        self.is_trained = True
        print("✅ Baseline Phishing Detection Model Trained Successfully!")

    def predict_risk(self, text):
        if not self.is_trained:
            raise Exception("Model is not trained yet!")
        
        X = self.vectorizer.transform([text])
        prob = self.model.predict_proba(X)[0][1]
        risk_score = int(prob * 100)
        
        return {
            "input": text,
            "is_phishing": bool(prob > 0.5),
            "risk_score": risk_score,
            "confidence": f"{max(prob, 1 - prob) * 100:.2f}%"
        }

if __name__ == "__main__":
    sample_data = [
        "https://login.microsoftonline.account-verify-sec.com",
        "https://bankofamerica-secure-login.net/update",
        "https://github.com/rinkipatel9918-netizen",
        "https://google.com",
        "Urgent: Your account is suspended! Click here to verify: http://bit.ly/fake-link"
    ]
    labels = [1, 1, 0, 0, 1]

    detector = PhishingDetector()
    detector.train_baseline(sample_data, labels)

    test_input = "http://login-verify-account-update.com"
    result = detector.predict_risk(test_input)
    print("\n🔍 Test Result:", result)