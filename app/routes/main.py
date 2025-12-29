"""
Main routes
"""
from flask import Blueprint, render_template, redirect, url_for
from flask_login import login_required, current_user
from app import db
from app.models import Scan, Alert, User
from sqlalchemy import desc
from datetime import datetime, timedelta

main_bp = Blueprint('main', __name__)
@main_bp.route('/')
def index():
    """Home page"""
    if current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))
    return render_template('index.html')

@main_bp.route('/dashboard')
@login_required
def dashboard():
    """Main dashboard"""
    print(f"[DASHBOARD] Accessed, current_user: {current_user}, is_authenticated: {current_user.is_authenticated}, user_id: {current_user.get_id()}")
    # Get statistics
    total_scans = Scan.query.filter_by(user_id=current_user.id).count()
    total_threats = Scan.query.filter_by(user_id=current_user.id).filter(
        Scan.category.in_(['Suspicious', 'Malicious'])
    ).count()
    
    recent_scans = Scan.query.filter_by(user_id=current_user.id).order_by(
        desc(Scan.created_at)
    ).limit(5).all()
    
    unread_alerts = Alert.query.filter_by(user_id=current_user.id, read=False).count()
    
    # Threat score distribution
    safe_count = Scan.query.filter_by(user_id=current_user.id, category='Safe').count()
    suspicious_count = Scan.query.filter_by(user_id=current_user.id, category='Suspicious').count()
    malicious_count = Scan.query.filter_by(user_id=current_user.id, category='Malicious').count()
    
    # Average threat score (last 7 days)
    week_ago = datetime.utcnow() - timedelta(days=7)
    week_scans = Scan.query.filter_by(user_id=current_user.id).filter(
        Scan.created_at >= week_ago
    ).all()
    avg_threat = sum([s.threat_score for s in week_scans]) / len(week_scans) if week_scans else 0
    
    return render_template('dashboard.html',
        total_scans=total_scans,
        total_threats=total_threats,
        recent_scans=recent_scans,
        unread_alerts=unread_alerts,
        safe_count=safe_count,
        suspicious_count=suspicious_count,
        malicious_count=malicious_count,
        avg_threat=round(avg_threat, 2)
    )

@main_bp.route('/history')
@login_required
def history():
    """Scan history page"""
    page = request.args.get('page', 1, type=int)
    scan_type = request.args.get('type', '', type=str)
    
    query = Scan.query.filter_by(user_id=current_user.id)
    
    if scan_type:
        query = query.filter_by(scan_type=scan_type)
    
    scans = query.order_by(desc(Scan.created_at)).paginate(page=page, per_page=20)
    
    return render_template('history.html', scans=scans, scan_type=scan_type)

@main_bp.route('/alerts')
@login_required
def alerts():
    """Alerts page"""
    page = request.args.get('page', 1, type=int)
    severity = request.args.get('severity', '', type=str)
    
    query = Alert.query.filter_by(user_id=current_user.id)
    
    if severity:
        query = query.filter_by(severity=severity)
    
    alerts = query.order_by(desc(Alert.created_at)).paginate(page=page, per_page=20)
    
    return render_template('alerts.html', alerts=alerts, severity=severity)

@main_bp.route('/alert/<int:alert_id>/read', methods=['POST'])
@login_required
def mark_alert_read(alert_id):
    """Mark alert as read"""
    alert = Alert.query.get_or_404(alert_id)
    if alert.user_id != current_user.id:
        return {'error': 'Unauthorized'}, 403
    
    alert.read = True
    db.session.commit()
    return {'status': 'success'}

@main_bp.route('/scan/<int:scan_id>')
@login_required
def scan_detail(scan_id):
    """Scan detail page"""
    scan = Scan.query.get_or_404(scan_id)
    if scan.user_id != current_user.id:
        return redirect(url_for('main.dashboard'))
    
    return render_template('scan_detail.html', scan=scan)

@main_bp.route('/recommendations')
@login_required
def recommendations():
    """Display security recommendations"""
    from app.utils.recommendation_engine import get_user_recommendations
    
    all_recommendations = get_user_recommendations(current_user, limit=20)
    
    return render_template('recommendations.html', recommendations=all_recommendations)

@main_bp.route('/api/recommendations')
@login_required
def get_recommendations_json():
    """Get recommendations as JSON for dashboard widget"""
    from flask import jsonify
    from app.utils.recommendation_engine import get_user_recommendations
    
    recommendations = get_user_recommendations(current_user, limit=5)
    
    return jsonify(recommendations)

from flask import request
