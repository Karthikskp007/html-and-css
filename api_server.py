#!/usr/bin/env python3
"""
Flask API Server for Android Security Threat Analyzer
Provides REST API endpoints for the web frontend
"""

from flask import Flask, request, jsonify
from flask_cors import CORS
from security_checker import SecurityAnalyzer
import logging

app = Flask(__name__)
CORS(app)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'service': 'Android Security Threat Analyzer API'
    })

@app.route('/api/check/email', methods=['POST'])
def check_email():
    """Check email security"""
    try:
        data = request.get_json()
        email = data.get('email', '').strip()
        
        if not email:
            return jsonify({'error': 'Email address is required'}), 400
        
        analyzer = SecurityAnalyzer()
        result = analyzer.check_email_security(email)
        
        return jsonify({
            'success': True,
            'data': result
        })
    
    except Exception as e:
        logger.error(f"Error checking email: {str(e)}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500

@app.route('/api/check/url', methods=['POST'])
def check_url():
    """Check URL security"""
    try:
        data = request.get_json()
        url = data.get('url', '').strip()
        
        if not url:
            return jsonify({'error': 'URL is required'}), 400
        
        analyzer = SecurityAnalyzer()
        result = analyzer.check_url_security(url)
        
        return jsonify({
            'success': True,
            'data': result
        })
    
    except Exception as e:
        logger.error(f"Error checking URL: {str(e)}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500

@app.route('/api/check/ip', methods=['POST'])
def check_ip():
    """Check IP address security"""
    try:
        data = request.get_json()
        ip_address = data.get('ip', '').strip()
        
        if not ip_address:
            return jsonify({'error': 'IP address is required'}), 400
        
        analyzer = SecurityAnalyzer()
        result = analyzer.check_ip_security(ip_address)
        
        return jsonify({
            'success': True,
            'data': result
        })
    
    except Exception as e:
        logger.error(f"Error checking IP: {str(e)}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500

@app.route('/api/check/all', methods=['POST'])
def check_all():
    """Run all security checks"""
    try:
        data = request.get_json()
        email = data.get('email', '').strip()
        url = data.get('url', '').strip()
        ip_address = data.get('ip', '').strip()
        
        analyzer = SecurityAnalyzer()
        results = {}
        
        if email:
            results['email'] = analyzer.check_email_security(email)
        
        if url:
            results['url'] = analyzer.check_url_security(url)
        
        if ip_address:
            results['ip'] = analyzer.check_ip_security(ip_address)
        
        results['summary'] = analyzer.generate_report()
        
        return jsonify({
            'success': True,
            'data': results
        })
    
    except Exception as e:
        logger.error(f"Error running all checks: {str(e)}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500

if __name__ == '__main__':
    print("""
    ╔═══════════════════════════════════════════════════════════╗
    ║     Android Security Threat Analyzer API Server          ║
    ║     Running on http://localhost:5000                      ║
    ╚═══════════════════════════════════════════════════════════╝
    """)
    app.run(host='0.0.0.0', port=5000, debug=True)
