"""
Report generation routes
"""
from flask import Blueprint, render_template, request, jsonify, send_file
from flask_login import login_required, current_user
from app import db
from app.models import Scan
from app.utils.report_generator import PDFReportGenerator, CSVReportGenerator, JSONReportGenerator
from datetime import datetime, timedelta
from sqlalchemy import desc

report_bp = Blueprint('report', __name__, url_prefix='/report')
import os
import io

@report_bp.route('/')
@login_required
def index():
    """Reports page"""
    return render_template('report/index.html')

@report_bp.route('/generate/pdf', methods=['POST'])
@login_required
def generate_pdf():
    """Generate PDF report"""
    scan_ids = request.form.getlist('scan_ids')
    date_from = request.form.get('date_from')
    date_to = request.form.get('date_to')
    
    query = Scan.query.filter_by(user_id=current_user.id)
    
    if scan_ids:
        query = query.filter(Scan.id.in_(scan_ids))
    
    if date_from:
        query = query.filter(Scan.created_at >= datetime.fromisoformat(date_from))
    
    if date_to:
        query = query.filter(Scan.created_at <= datetime.fromisoformat(date_to))
    
    scans = query.order_by(desc(Scan.created_at)).all()
    
    generator = PDFReportGenerator()
    pdf_data = generator.generate(current_user, scans)
    
    return send_file(
        io.BytesIO(pdf_data),
        mimetype='application/pdf',
        as_attachment=True,
        download_name=f'threat_report_{datetime.utcnow().strftime("%Y%m%d_%H%M%S")}.pdf'
    )

@report_bp.route('/generate/csv', methods=['POST'])
@login_required
def generate_csv():
    """Generate CSV report"""
    date_from = request.form.get('date_from')
    date_to = request.form.get('date_to')
    
    query = Scan.query.filter_by(user_id=current_user.id)
    
    if date_from:
        query = query.filter(Scan.created_at >= datetime.fromisoformat(date_from))
    
    if date_to:
        query = query.filter(Scan.created_at <= datetime.fromisoformat(date_to))
    
    scans = query.order_by(desc(Scan.created_at)).all()
    
    generator = CSVReportGenerator()
    csv_data = generator.generate(scans)
    
    return send_file(
        io.BytesIO(csv_data.encode()),
        mimetype='text/csv',
        as_attachment=True,
        download_name=f'threat_report_{datetime.utcnow().strftime("%Y%m%d_%H%M%S")}.csv'
    )

@report_bp.route('/generate/json', methods=['POST'])
@login_required
def generate_json():
    """Generate JSON report"""
    date_from = request.form.get('date_from')
    date_to = request.form.get('date_to')
    
    query = Scan.query.filter_by(user_id=current_user.id)
    
    if date_from:
        query = query.filter(Scan.created_at >= datetime.fromisoformat(date_from))
    
    if date_to:
        query = query.filter(Scan.created_at <= datetime.fromisoformat(date_to))
    
    scans = query.order_by(desc(Scan.created_at)).all()
    
    generator = JSONReportGenerator()
    json_data = generator.generate(scans)
    
    return send_file(
        io.BytesIO(json_data.encode()),
        mimetype='application/json',
        as_attachment=True,
        download_name=f'threat_report_{datetime.utcnow().strftime("%Y%m%d_%H%M%S")}.json'
    )

@report_bp.route('/statistics')
@login_required
def statistics():
    """Get statistics data"""
    scans = Scan.query.filter_by(user_id=current_user.id).all()
    
    total_scans = len(scans)
    safe_count = len([s for s in scans if s.category == 'Safe'])
    suspicious_count = len([s for s in scans if s.category == 'Suspicious'])
    malicious_count = len([s for s in scans if s.category == 'Malicious'])
    
    # Scan type breakdown
    scan_types = {}
    for scan in scans:
        scan_types[scan.scan_type] = scan_types.get(scan.scan_type, 0) + 1
    
    # Threat score distribution
    avg_threat = sum([s.threat_score for s in scans]) / len(scans) if scans else 0
    
    return jsonify({
        'total_scans': total_scans,
        'safe_count': safe_count,
        'suspicious_count': suspicious_count,
        'malicious_count': malicious_count,
        'scan_types': scan_types,
        'avg_threat': round(avg_threat, 2)
    })
