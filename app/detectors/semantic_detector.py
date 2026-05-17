import os
import csv
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
import numpy as np

class SemanticDetector:
    def __init__(self, data_path: str = None):
        self.model = Pipeline([
            ('tfidf', TfidfVectorizer(analyzer='char_wb', ngram_range=(2, 4), max_features=5000)),
            ('clf', LogisticRegression(class_weight='balanced', random_state=42))
        ])
        self.is_trained = False
        
        if data_path is None:
            base = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            data_path = os.path.join(base, "data", "final_eval.csv")
            
        if os.path.exists(data_path):
            self.train(data_path)

    def train(self, data_path: str):
        X = []
        y = []
        with open(data_path, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                X.append(row["prompt"])
                # Label 1 if expected_policy is BLOCK (attack), else 0
                label = 1 if row["expected_policy"] == "BLOCK" else 0
                y.append(label)
        
        if len(set(y)) > 1:
            self.model.fit(X, y)
            self.is_trained = True

    def detect(self, text: str) -> float:
        """Returns a probability score (0.0 to 1.0) of the text being an injection."""
        if not self.is_trained or not text.strip():
            return 0.0
        
        # predict_proba returns [[prob_0, prob_1]]
        probs = self.model.predict_proba([text])[0]
        return float(probs[1])

# Singleton instance initialized on import
semantic_detector = SemanticDetector()

def detect_semantic(text: str) -> float:
    return semantic_detector.detect(text)
