"""
AEGIS AI — Main Flask Application
AI-Powered Threat & Phishing Detection System
Includes ML Training Pipeline + Rule-Based Hybrid Engine
"""

from flask import Flask, render_template, request, jsonify, Response
from utils.email_analyzer import analyze_email
from utils.url_analyzer import analyze_url
from utils.threat_engine import ThreatEngine
from utils.ml_trainer import (
    train_models, is_trained, load_meta,
    get_ml_prediction, DATA_PATH
)
import json
import threading
import queue
import csv
import os
from datetime import datetime

app = Flask(__name__)
threat_engine = ThreatEngine()

# In-memory scan history
scan_history = []

# Training state
training_state = {'is_training': False, 'progress': 0, 'message': '', 'log': []}
training_queue = queue.Queue()


def blend_with_ml(base_result, text):
    """Blend rule-based score with ML model probabilities (60/40 split)."""
    ml_preds = get_ml_prediction(text)
    if not ml_preds or 'error' in ml_preds:
        base_result['ml_available'] = False
        return base_result

    ensemble = ml_preds.get('ensemble', {})
    ml_phish_prob = ensemble.get('phishing_probability', 0)

    base_score = base_result.get('score', 0)
    blended_score = round(min((base_score * 0.6) + (ml_phish_prob * 0.4), 100), 1)

    if blended_score >= 20:
        risk_level, risk_color = 'CRITICAL', 'critical'
    elif blended_score >= 12:
        risk_level, risk_color = 'HIGH', 'high'
    elif blended_score >= 6:
        risk_level, risk_color = 'MEDIUM', 'medium'
    elif blended_score >= 2:
        risk_level, risk_color = 'LOW', 'low'
    else:
        risk_level, risk_color = 'SAFE', 'safe'

    verdict_map = {
        'critical': 'PHISHING DETECTED — DO NOT ENGAGE',
        'high': 'LIKELY PHISHING',
        'medium': 'SUSPICIOUS — EXERCISE CAUTION',
        'low': 'LOW RISK — VERIFY SOURCE',
        'safe': 'CONTENT APPEARS SAFE'
    }

    base_result['score'] = blended_score
    base_result['risk_level'] = risk_level
    base_result['risk_color'] = risk_color
    base_result['verdict'] = base_result.get('verdict') if blended_score >= 12 else verdict_map[risk_color]
    base_result['confidence'] = round(min(98, 50 + blended_score * 1.5), 1)
    base_result['ml_available'] = True
    base_result['ml_predictions'] = {
        name: {
            'phishing_prob': v['phishing_probability'],
            'prediction': 'PHISHING' if v['prediction'] == 1 else 'LEGITIMATE'
        }
        for name, v in ml_preds.items()
    }
    base_result['ml_ensemble_prob'] = ml_phish_prob
    return base_result


@app.route('/')
def index():
    stats = {
        'total_scans': len(scan_history),
        'threats_detected': sum(1 for s in scan_history if s['risk_level'] in ['HIGH', 'CRITICAL']),
        'safe_scans': sum(1 for s in scan_history if s['risk_level'] == 'SAFE'),
        'medium_risk': sum(1 for s in scan_history if s['risk_level'] == 'MEDIUM'),
    }
    return render_template('index.html',
        stats=stats,
        history=scan_history[-10:][::-1],
        ml_trained=is_trained(),
        ml_meta=load_meta() if is_trained() else None
    )


@app.route('/scan/email', methods=['POST'])
def scan_email():
    data = request.get_json()
    body = data.get('email_text', '')
    subject = data.get('subject', '')
    sender = data.get('sender', '')
    if not body:
        return jsonify({'error': 'No email content provided'}), 400
    result = analyze_email(body, subject, sender)
    if is_trained():
        result = blend_with_ml(result, f"{sender} {subject} {body}")
    result.update({'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'), 'type': 'Email',
                   'input_preview': f"From: {sender[:30]} | {subject[:30]}"})
    scan_history.append(result)
    return jsonify(result)


@app.route('/scan/url', methods=['POST'])
def scan_url():
    data = request.get_json()
    url = data.get('url', '').strip()
    if not url:
        return jsonify({'error': 'No URL provided'}), 400
    result = analyze_url(url)
    if is_trained():
        result = blend_with_ml(result, url)
    result.update({'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'), 'type': 'URL',
                   'input_preview': url[:60]})
    scan_history.append(result)
    return jsonify(result)


@app.route('/scan/text', methods=['POST'])
def scan_text():
    data = request.get_json()
    text = data.get('text', '')
    if not text:
        return jsonify({'error': 'No text provided'}), 400
    result = threat_engine.analyze_text(text)
    if is_trained():
        result = blend_with_ml(result, text)
    result.update({'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'), 'type': 'Text',
                   'input_preview': text[:60]})
    scan_history.append(result)
    return jsonify(result)


@app.route('/ml/status')
def ml_status():
    return jsonify({'trained': is_trained(), 'is_training': training_state['is_training'], 'meta': load_meta()})


@app.route('/ml/train', methods=['POST'])
def ml_train():
    if training_state['is_training']:
        return jsonify({'error': 'Training already in progress'}), 400

    def run_training():
        training_state['is_training'] = True
        training_state['log'] = []

        def callback(msg, pct):
            training_state['message'] = msg
            training_state['progress'] = pct
            training_state['log'].append(msg)
            training_queue.put({'msg': msg, 'pct': pct})

        try:
            meta = train_models(progress_callback=callback)
            training_state['is_training'] = False
            training_queue.put({'done': True, 'meta': meta})
        except Exception as e:
            training_state['is_training'] = False
            training_queue.put({'error': str(e)})

    threading.Thread(target=run_training, daemon=True).start()
    return jsonify({'started': True})


@app.route('/ml/train/stream')
def ml_train_stream():
    def generate():
        while True:
            try:
                item = training_queue.get(timeout=30)
                yield f"data: {json.dumps(item)}\n\n"
                if item.get('done') or item.get('error'):
                    break
            except queue.Empty:
                yield 'data: {"ping":true}\n\n'
    return Response(generate(), mimetype='text/event-stream')


@app.route('/ml/dataset')
def get_dataset():
    rows = []
    try:
        with open(DATA_PATH, 'r') as f:
            for row in csv.DictReader(f):
                rows.append(row)
    except:
        pass
    return jsonify({'samples': rows, 'count': len(rows)})


@app.route('/ml/dataset/add', methods=['POST'])
def add_sample():
    data = request.get_json()
    text = data.get('text', '').strip()
    label = data.get('label')
    dtype = data.get('type', 'text')
    if not text or label is None:
        return jsonify({'error': 'text and label required'}), 400
    with open(DATA_PATH, 'a', newline='') as f:
        csv.writer(f).writerow([text, int(label), dtype])
    total = sum(1 for _ in open(DATA_PATH)) - 1
    return jsonify({'added': True, 'total': total})


@app.route('/stats')
def stats():
    return jsonify({
        'total_scans': len(scan_history),
        'threats_detected': sum(1 for s in scan_history if s['risk_level'] in ['HIGH', 'CRITICAL']),
        'safe_scans': sum(1 for s in scan_history if s['risk_level'] == 'SAFE'),
        'medium_risk': sum(1 for s in scan_history if s['risk_level'] == 'MEDIUM'),
    })


@app.route('/history')
def history():
    return jsonify(scan_history[-50:][::-1])


if __name__ == '__main__':
    app.run(debug=True, port=5000)
