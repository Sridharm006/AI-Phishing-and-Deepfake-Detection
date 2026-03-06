"""
AEGIS AI — Machine Learning Training Engine
============================================
Trains multiple ML models on labeled phishing/legitimate data:
- Multinomial Naive Bayes (fast, great for text)
- Random Forest Classifier (ensemble, robust)
- Logistic Regression (interpretable, reliable)

Uses TF-IDF vectorization with n-grams for feature extraction.
Models are saved to /models/ for live inference.
"""

import os
import json
import time
import numpy as np
import pandas as pd
import joblib
from datetime import datetime

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, confusion_matrix, classification_report
)
from sklearn.pipeline import Pipeline

# ── Paths ──────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_DIR = os.path.join(BASE_DIR, 'models')
DATA_PATH = os.path.join(BASE_DIR, 'training_data', 'dataset.csv')
META_PATH = os.path.join(MODEL_DIR, 'model_meta.json')
os.makedirs(MODEL_DIR, exist_ok=True)


# ── Feature Engineering ────────────────────────────────────────
def extract_features_text(text):
    """Add hand-crafted features alongside TF-IDF."""
    import re
    t = text.lower()
    return {
        'has_url': 1 if re.search(r'https?://', t) else 0,
        'url_count': len(re.findall(r'https?://', t)),
        'has_urgent': 1 if any(w in t for w in ['urgent', 'immediately', 'act now', 'expires', 'suspended']) else 0,
        'has_money': 1 if any(w in t for w in ['$', 'prize', 'winner', 'lottery', 'bitcoin', 'wire transfer']) else 0,
        'has_credential': 1 if any(w in t for w in ['password', 'ssn', 'credit card', 'verify', 'social security']) else 0,
        'has_threat': 1 if any(w in t for w in ['arrest', 'legal action', 'police', 'banned', 'suspended']) else 0,
        'exclamation_count': t.count('!'),
        'caps_ratio': sum(1 for c in text if c.isupper()) / max(len(text), 1),
        'has_ip_url': 1 if re.search(r'https?://\d{1,3}\.\d{1,3}', t) else 0,
    }


# ── Training Pipeline ──────────────────────────────────────────
def train_models(progress_callback=None):
    """
    Main training function. Trains 3 models + ensemble.
    Returns training metrics and model metadata.
    """

    def emit(msg, pct):
        if progress_callback:
            progress_callback(msg, pct)

    emit("Loading training dataset...", 5)
    df = pd.read_csv(DATA_PATH)
    df = df.dropna(subset=['text', 'label'])
    df['label'] = df['label'].astype(int)
    df['text'] = df['text'].fillna('').astype(str)

    emit(f"Dataset loaded: {len(df)} samples ({df['label'].sum()} phishing, {(df['label']==0).sum()} legitimate)", 10)

    X = df['text'].values
    y = df['label'].values

    # Train/test split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    emit(f"Split: {len(X_train)} training, {len(X_test)} testing samples", 15)

    # Shared TF-IDF vectorizer
    emit("Building TF-IDF feature vectors (unigrams + bigrams)...", 25)
    vectorizer = TfidfVectorizer(
        ngram_range=(1, 2),
        max_features=5000,
        stop_words='english',
        sublinear_tf=True,
        min_df=2
    )
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)
    emit(f"Feature matrix: {X_train_vec.shape[1]} TF-IDF features extracted", 35)

    results = {}
    trained_models = {}

    # ── Model 1: Naive Bayes ──────────────────────────────────
    emit("Training Model 1: Multinomial Naive Bayes...", 45)
    t0 = time.time()
    nb = MultinomialNB(alpha=0.1)
    nb.fit(X_train_vec, y_train)
    nb_pred = nb.predict(X_test_vec)
    nb_time = round(time.time() - t0, 3)

    nb_cv = cross_val_score(nb, X_train_vec, y_train, cv=5, scoring='f1').mean()
    results['naive_bayes'] = _calc_metrics(y_test, nb_pred, nb_cv, nb_time, 'Naive Bayes')
    trained_models['naive_bayes'] = nb
    emit(f"Naive Bayes: Accuracy={results['naive_bayes']['accuracy']}% F1={results['naive_bayes']['f1']}%", 58)

    # ── Model 2: Random Forest ────────────────────────────────
    emit("Training Model 2: Random Forest (100 trees)...", 62)
    t0 = time.time()
    rf = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1, max_depth=12)
    rf.fit(X_train_vec, y_train)
    rf_pred = rf.predict(X_test_vec)
    rf_time = round(time.time() - t0, 3)

    rf_cv = cross_val_score(rf, X_train_vec, y_train, cv=5, scoring='f1').mean()
    results['random_forest'] = _calc_metrics(y_test, rf_pred, rf_cv, rf_time, 'Random Forest')
    trained_models['random_forest'] = rf
    emit(f"Random Forest: Accuracy={results['random_forest']['accuracy']}% F1={results['random_forest']['f1']}%", 78)

    # ── Model 3: Logistic Regression ──────────────────────────
    emit("Training Model 3: Logistic Regression...", 82)
    t0 = time.time()
    lr = LogisticRegression(C=1.0, max_iter=1000, random_state=42)
    lr.fit(X_train_vec, y_train)
    lr_pred = lr.predict(X_test_vec)
    lr_time = round(time.time() - t0, 3)

    lr_cv = cross_val_score(lr, X_train_vec, y_train, cv=5, scoring='f1').mean()
    results['logistic_regression'] = _calc_metrics(y_test, lr_pred, lr_cv, lr_time, 'Logistic Regression')
    trained_models['logistic_regression'] = lr
    emit(f"Logistic Regression: Accuracy={results['logistic_regression']['accuracy']}% F1={results['logistic_regression']['f1']}%", 90)

    # ── Ensemble: Majority Vote ────────────────────────────────
    emit("Computing ensemble (majority voting)...", 93)
    ensemble_pred = np.round(
        (nb_pred + rf_pred + lr_pred) / 3
    ).astype(int)
    results['ensemble'] = _calc_metrics(y_test, ensemble_pred, None, 0, 'Ensemble (Majority Vote)')
    emit(f"Ensemble: Accuracy={results['ensemble']['accuracy']}% F1={results['ensemble']['f1']}%", 96)

    # ── Save Models ───────────────────────────────────────────
    emit("Saving trained models to disk...", 97)
    joblib.dump(vectorizer, os.path.join(MODEL_DIR, 'vectorizer.pkl'))
    for name, model in trained_models.items():
        joblib.dump(model, os.path.join(MODEL_DIR, f'{name}.pkl'))

    # Determine best model
    best = max(results, key=lambda k: results[k]['f1'])

    # Save metadata
    meta = {
        'trained_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'total_samples': len(df),
        'train_samples': len(X_train),
        'test_samples': len(X_test),
        'phishing_samples': int(df['label'].sum()),
        'legit_samples': int((df['label'] == 0).sum()),
        'features': int(X_train_vec.shape[1]),
        'best_model': best,
        'results': results,
        'top_phishing_words': _top_features(vectorizer, nb, 15, 1),
        'top_legit_words': _top_features(vectorizer, nb, 15, 0),
    }
    with open(META_PATH, 'w') as f:
        json.dump(meta, f, indent=2)

    emit("✅ All models trained and saved successfully!", 100)
    return meta


def _calc_metrics(y_true, y_pred, cv_score, train_time, name):
    cm = confusion_matrix(y_true, y_pred)
    tn, fp, fn, tp = cm.ravel() if cm.shape == (2, 2) else (0, 0, 0, 0)
    return {
        'name': name,
        'accuracy': round(accuracy_score(y_true, y_pred) * 100, 2),
        'precision': round(precision_score(y_true, y_pred, zero_division=0) * 100, 2),
        'recall': round(recall_score(y_true, y_pred, zero_division=0) * 100, 2),
        'f1': round(f1_score(y_true, y_pred, zero_division=0) * 100, 2),
        'cv_f1': round(float(cv_score) * 100, 2) if cv_score is not None else None,
        'train_time': train_time,
        'confusion_matrix': {
            'TP': int(tp), 'TN': int(tn),
            'FP': int(fp), 'FN': int(fn)
        }
    }


def _top_features(vectorizer, nb_model, n, label_idx):
    """Get top TF-IDF features for a given class."""
    try:
        feat_names = np.array(vectorizer.get_feature_names_out())
        log_probs = nb_model.feature_log_prob_[label_idx]
        top_idx = np.argsort(log_probs)[-n:][::-1]
        return feat_names[top_idx].tolist()
    except:
        return []


def is_trained():
    """Check if models exist on disk."""
    return os.path.exists(os.path.join(MODEL_DIR, 'vectorizer.pkl'))


def load_meta():
    """Load saved training metadata."""
    if os.path.exists(META_PATH):
        with open(META_PATH) as f:
            return json.load(f)
    return None


def get_ml_prediction(text):
    """
    Run ML inference using all trained models.
    Returns probability scores and ensemble verdict.
    """
    if not is_trained():
        return None

    try:
        vectorizer = joblib.load(os.path.join(MODEL_DIR, 'vectorizer.pkl'))
        X = vectorizer.transform([text])

        predictions = {}
        for model_name in ['naive_bayes', 'random_forest', 'logistic_regression']:
            model_path = os.path.join(MODEL_DIR, f'{model_name}.pkl')
            if os.path.exists(model_path):
                model = joblib.load(model_path)
                pred = model.predict(X)[0]
                proba = model.predict_proba(X)[0] if hasattr(model, 'predict_proba') else [0.5, 0.5]
                predictions[model_name] = {
                    'prediction': int(pred),
                    'phishing_probability': round(float(proba[1]) * 100, 1),
                    'legit_probability': round(float(proba[0]) * 100, 1),
                }

        # Ensemble by averaging probabilities
        if predictions:
            avg_prob = sum(v['phishing_probability'] for v in predictions.values()) / len(predictions)
            ensemble_pred = 1 if avg_prob >= 50 else 0
            predictions['ensemble'] = {
                'prediction': ensemble_pred,
                'phishing_probability': round(avg_prob, 1),
                'legit_probability': round(100 - avg_prob, 1),
            }

        return predictions
    except Exception as e:
        return {'error': str(e)}
