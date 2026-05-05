"""
Scanner routes
"""
from flask import Blueprint, render_template, request, jsonify, current_app
from flask_login import login_required, current_user
from app import db
from app.models import Scan, Alert, CustomList
from app.scanners import url_scanner, file_scanner, email_scanner, qr_scanner
from app.utils.recommendation_engine import get_user_recommendations
from datetime import datetime
import os

scanner_bp = Blueprint('scanner', __name__, url_prefix='/scanner')

@scanner_bp.route('/')
@login_required
def index():
    """Scanner main page"""
    return render_template('scanner/index.html')

@scanner_bp.route('/url', methods=['GET', 'POST'])
@login_required
def scan_url():
    """URL scanner page"""
    if request.method == 'GET':
        return render_template('scanner/url.html')
    
    # AJAX POST request
    url = request.form.get('url', '').strip()
    
    if not url:
        return jsonify({'error': 'URL is required'}), 400
    
    # Check custom lists
    whitelist_item = CustomList.query.filter_by(
        user_id=current_user.id,
        item_value=url,
        list_type='whitelist'
    ).first()
    
    if whitelist_item:
        result = {
            'threat_score': 0,
            'category': 'Safe',
            'threats': ['Whitelisted by user']
        }
    else:
        # Perform scan
        result = url_scanner.scan(url)
    
    # Store result
    scan = Scan(
        user_id=current_user.id,
        scan_type='URL',
        target=url,
        threat_score=result.get('threat_score', 0),
        category=result.get('category', 'Safe')
    )
    scan.set_threats(result.get('threats', []))
    scan.set_details(result.get('details', {}))
    
    db.session.add(scan)
    db.session.commit()
    
    # Create alert if threat detected
    if result.get('threat_score', 0) > 40:
        severity_map = {
            'Critical': 'critical',
            'High': 'high',
            'Medium': 'medium',
            'Low': 'low'
        }
        alert = Alert(
            user_id=current_user.id,
            scan_id=scan.id,
            alert_type='URL_THREAT',
            title=f'Suspicious URL Detected: {url[:50]}',
            message=f'Threat Score: {result.get("threat_score", 0)}%',
            severity=severity_map.get(result.get('category'), 'medium')
        )
        db.session.add(alert)
        db.session.commit()
    
    # Generate recommendations based on updated scan results
    recommendations = get_user_recommendations(current_user, limit=5)

    return jsonify({
        'scan_id': scan.id,
        'url': url,
        'threat_score': result.get('threat_score', 0),
        'category': result.get('category', 'Safe'),
        'confidence': result.get('confidence', 0),
        'model_used': result.get('model_used', 'Traditional Analysis'),
        'threats': result.get('threats', []),
        'tags': result.get('tags', []),
        'reasoning': result.get('reasoning', {}),
        'indicators': result.get('indicators', {}),
        'threat_breakdown': result.get('threat_breakdown', []),
        'details': result.get('details', {}),
        'recommendations': recommendations
    })

@scanner_bp.route('/file', methods=['GET', 'POST'])
@login_required
def scan_file():
    """File scanner page"""
    if request.method == 'GET':
        return render_template('scanner/file.html')
    
    # Check if file is provided
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400
    
    file = request.files['file']
    
    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400
    
    # Save file temporarily
    filename = f"{current_user.id}_{datetime.utcnow().timestamp()}_{file.filename}"
    filepath = os.path.join(current_app.config['UPLOAD_FOLDER'], filename)
    file.save(filepath)
    
    try:
        # Perform scan
        result = file_scanner.scan(filepath)
        
        # Store result
        scan = Scan(
            user_id=current_user.id,
            scan_type='File',
            target=file.filename,
            threat_score=result.get('threat_score', 0),
            category=result.get('category', 'Safe')
        )
        scan.set_threats(result.get('threats', []))
        scan.set_details(result.get('details', {}))
        
        db.session.add(scan)
        db.session.commit()
        
        # Create alert if threat detected
        if result.get('threat_score', 0) > 40:
            severity_map = {
                'Critical': 'critical',
                'High': 'high',
                'Medium': 'medium',
                'Low': 'low'
            }
            alert = Alert(
                user_id=current_user.id,
                scan_id=scan.id,
                alert_type='FILE_THREAT',
                title=f'Suspicious File Detected: {file.filename[:50]}',
                message=f'Threat Score: {result.get("threat_score", 0)}%',
                severity=severity_map.get(result.get('category'), 'medium')
            )
            db.session.add(alert)
            db.session.commit()
        
        # Generate recommendations based on updated scan results
        recommendations = get_user_recommendations(current_user, limit=5)

        return jsonify({
            'scan_id': scan.id,
            'threat_score': scan.threat_score,
            'category': scan.category,
            'confidence': result.get('confidence', 0),
            'threats': scan.get_threats(),
            'recommendations': recommendations
        })
    finally:
        # Clean up
        if os.path.exists(filepath):
            os.remove(filepath)

@scanner_bp.route('/email', methods=['GET', 'POST'])
@login_required
def scan_email():
    """Email scanner page"""
    if request.method == 'GET':
        return render_template('scanner/email.html')
    
    email_content = request.form.get('email_content', '').strip()
    
    if not email_content:
        return jsonify({'error': 'Email content is required'}), 400
    
    # Perform scan
    result = email_scanner.scan(email_content)
    
    # Store result
    scan = Scan(
        user_id=current_user.id,
        scan_type='Email',
        target=email_content[:100],
        threat_score=result.get('threat_score', 0),
        category=result.get('category', 'Safe')
    )
    scan.set_threats(result.get('threats', []))
    scan.set_details(result.get('details', {}))
    
    db.session.add(scan)
    db.session.commit()
    
    # Create alert if threat detected
    if result.get('threat_score', 0) > 40:
        alert = Alert(
            user_id=current_user.id,
            scan_id=scan.id,
            alert_type='EMAIL_THREAT',
            title='Suspicious Email Detected',
            message=f'Threat Score: {result.get("threat_score", 0)}%',
            severity='high' if result.get('threat_score', 0) > 70 else 'medium'
        )
        db.session.add(alert)
        db.session.commit()
    
    # Generate recommendations based on updated scan results
    recommendations = get_user_recommendations(current_user, limit=5)

    return jsonify({
        'scan_id': scan.id,
        'threat_score': scan.threat_score,
        'category': scan.category,
        'threats': scan.get_threats(),
        'recommendations': recommendations
    })

@scanner_bp.route('/qr', methods=['GET', 'POST'])
@login_required
def scan_qr():
    """QR code scanner page"""
    if request.method == 'GET':
        return render_template('scanner/qr.html')
    
    if 'qr_image' not in request.files:
        return jsonify({'error': 'No image provided'}), 400
    
    qr_image = request.files['qr_image']
    
    if qr_image.filename == '':
        return jsonify({'error': 'No file selected'}), 400
    
    # Save file temporarily
    filename = f"{current_user.id}_qr_{datetime.utcnow().timestamp()}.png"
    filepath = os.path.join(current_app.config['UPLOAD_FOLDER'], filename)
    qr_image.save(filepath)
    
    try:
        # Perform scan
        result = qr_scanner.scan(filepath)
        
        # Store result
        scan = Scan(
            user_id=current_user.id,
            scan_type='QR',
            target=result.get('decoded_data', 'Unknown QR')[:100],
            threat_score=result.get('threat_score', 0),
            category=result.get('category', 'Safe')
        )
        scan.set_threats(result.get('threats', []))
        scan.set_details(result.get('details', {}))
        
        db.session.add(scan)
        db.session.commit()
        
        # Create alert if threat detected
        if result.get('threat_score', 0) > 40:
            alert = Alert(
                user_id=current_user.id,
                scan_id=scan.id,
                alert_type='QR_THREAT',
                title='Suspicious QR Code Detected',
                message=f'Threat Score: {result.get("threat_score", 0)}%',
                severity='high' if result.get('threat_score', 0) > 70 else 'medium'
            )
            db.session.add(alert)
            db.session.commit()
        
        # Generate recommendations based on updated scan results
        recommendations = get_user_recommendations(current_user, limit=5)

        return jsonify({
            'scan_id': scan.id,
            'decoded_data': result.get('decoded_data'),
            'threat_score': scan.threat_score,
            'category': scan.category,
            'threats': scan.get_threats(),
            'recommendations': recommendations
        })
    finally:
        # Clean up
        if os.path.exists(filepath):
            os.remove(filepath)

@scanner_bp.route('/custom-lists')
@login_required
def custom_lists():
    """Custom lists management"""
    whitelist = CustomList.query.filter_by(user_id=current_user.id, list_type='whitelist').all()
    blacklist = CustomList.query.filter_by(user_id=current_user.id, list_type='blacklist').all()
    
    return render_template('scanner/custom_lists.html', whitelist=whitelist, blacklist=blacklist)

@scanner_bp.route('/custom-lists/add', methods=['POST'])
@login_required
def add_custom_list():
    """Add item to custom list"""
    item_value = request.form.get('item_value', '').strip()
    item_type = request.form.get('item_type', 'URL')
    list_type = request.form.get('list_type', 'whitelist')
    
    if not item_value:
        return jsonify({'error': 'Item value required'}), 400
    
    # Check if already exists
    existing = CustomList.query.filter_by(
        user_id=current_user.id,
        item_value=item_value,
        list_type=list_type
    ).first()
    
    if existing:
        return jsonify({'error': 'Item already in list'}), 400
    
    custom_list = CustomList(
        user_id=current_user.id,
        item_value=item_value,
        item_type=item_type,
        list_type=list_type
    )
    
    db.session.add(custom_list)
    db.session.commit()
    
    return jsonify({'status': 'success'})

@scanner_bp.route('/custom-lists/<int:list_id>/remove', methods=['POST'])
@login_required
def remove_custom_list(list_id):
    """Remove item from custom list"""
    custom_list = CustomList.query.get_or_404(list_id)
    
    if custom_list.user_id != current_user.id:
        return jsonify({'error': 'Unauthorized'}), 403
    
    db.session.delete(custom_list)
    db.session.commit()
    
    return jsonify({'status': 'success'})
