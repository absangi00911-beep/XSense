"""
Recommendation Engine for Threat Detection System
Provides intelligent recommendations based on scan history and threat patterns
"""
from app.models import Scan, Alert, CustomList
from datetime import datetime, timedelta
from sqlalchemy import func, desc
from collections import Counter


class RecommendationEngine:
    """Generate security recommendations based on user activity and threat patterns"""
    
    def __init__(self, user):
        """Initialize recommendation engine for a specific user"""
        self.user = user
        self.recommendations = []
    
    def generate_recommendations(self):
        """Generate all types of recommendations"""
        self.recommendations = []
        
        self._recommend_based_on_threat_patterns()
        self._recommend_based_on_scan_gaps()
        self._recommend_based_on_threat_frequency()
        self._recommend_based_on_alert_patterns()
        self._recommend_based_on_custom_lists()
        
        # Sort by priority (importance score) in descending order
        self.recommendations.sort(key=lambda x: x['priority'], reverse=True)
        
        return self.recommendations
    
    def _recommend_based_on_threat_patterns(self):
        """Recommend actions based on detected threat patterns"""
        scans = Scan.query.filter_by(user_id=self.user.id).all()
        
        if not scans:
            return
        
        # Count malicious and suspicious scans
        malicious_count = len([s for s in scans if s.category == 'Malicious'])
        suspicious_count = len([s for s in scans if s.category == 'Suspicious'])
        
        if malicious_count > 5:
            self.recommendations.append({
                'id': 'high_malware_activity',
                'title': 'High Malware Detection Rate',
                'description': f'You have detected {malicious_count} malicious items. Consider implementing stronger endpoint protection and reviewing suspicious sources.',
                'action': 'Review detected threats',
                'priority': 95,
                'type': 'threat_pattern',
                'icon': '⚠️'
            })
        
        if suspicious_count > 10:
            self.recommendations.append({
                'id': 'high_suspicious_activity',
                'title': 'Elevated Suspicious Activity',
                'description': f'You have {suspicious_count} suspicious items flagged. Review and whitelist legitimate items or add suspicious sources to your blocklist.',
                'action': 'Review suspicious scans',
                'priority': 85,
                'type': 'threat_pattern',
                'icon': '🔍'
            })
    
    def _recommend_based_on_scan_gaps(self):
        """Recommend scanning for areas with no recent scans"""
        now = datetime.utcnow()
        week_ago = now - timedelta(days=7)
        
        scans = Scan.query.filter_by(user_id=self.user.id).all()
        scans_this_week = [s for s in scans if s.created_at >= week_ago]
        
        scan_types = Counter([s.scan_type for s in scans_this_week])
        all_types = {'url', 'file', 'email', 'qr'}
        untested_types = all_types - set(scan_types.keys())
        
        if untested_types:
            types_str = ', '.join(sorted(untested_types))
            self.recommendations.append({
                'id': 'untested_scan_types',
                'title': f'Missing {types_str.title()} Scans',
                'description': f'You haven\'t performed {types_str} scans this week. Maintain consistent security by testing all threat vectors.',
                'action': f'Scan {types_str}',
                'priority': 70,
                'type': 'scan_gap',
                'icon': '📊'
            })
        
        # Recommend frequent scanning if threats detected
        if len(scans) > 0:
            avg_threat = sum([s.threat_score for s in scans]) / len(scans)
            if avg_threat > 40:
                self.recommendations.append({
                    'id': 'increase_scan_frequency',
                    'title': 'Increase Scan Frequency',
                    'description': f'Your average threat score is {avg_threat:.1f}/100. Consider running daily scans to catch threats early.',
                    'action': 'Schedule daily scans',
                    'priority': 80,
                    'type': 'scan_gap',
                    'icon': '⏱️'
                })
    
    def _recommend_based_on_threat_frequency(self):
        """Recommend blocking frequently detected threats"""
        scans = Scan.query.filter_by(user_id=self.user.id).all()
        
        # Extract threat sources from scan details
        threat_sources = []
        for scan in scans:
            if scan.details and 'source' in scan.details:
                threat_sources.append(scan.details['source'])
        
        # Count threat frequency
        source_counts = Counter(threat_sources)
        
        # Recommend blocking top threats
        for source, count in source_counts.most_common(3):
            if count >= 3:
                # Check if already in blocklist
                existing = CustomList.query.filter_by(
                    user_id=self.user.id,
                    item_value=source,
                    list_type='blocklist'
                ).first()
                
                if not existing:
                    self.recommendations.append({
                        'id': f'block_{source.replace(".", "_")}',
                        'title': f'Block Repeated Threat: {source}',
                        'description': f'You detected {count} threats from "{source}". Add it to your blocklist for automatic blocking.',
                        'action': 'Add to blocklist',
                        'priority': 75,
                        'type': 'threat_frequency',
                        'threat_source': source,
                        'icon': '🚫'
                    })
    
    def _recommend_based_on_alert_patterns(self):
        """Recommend actions based on alert patterns"""
        recent_alerts = Alert.query.filter_by(user_id=self.user.id)\
            .filter(Alert.created_at >= datetime.utcnow() - timedelta(days=30))\
            .all()
        
        if len(recent_alerts) > 10:
            critical_alerts = [a for a in recent_alerts if a.severity == 'critical']
            if critical_alerts:
                self.recommendations.append({
                    'id': 'handle_critical_alerts',
                    'title': 'Address Critical Security Alerts',
                    'description': f'You have {len(critical_alerts)} critical alerts. Review and respond to these immediately.',
                    'action': 'View alerts',
                    'priority': 98,
                    'type': 'alert_pattern',
                    'icon': '🚨'
                })
        
        # Alert severity distribution
        severity_counts = Counter([a.severity for a in recent_alerts])
        if severity_counts.get('high', 0) > 5:
            self.recommendations.append({
                'id': 'reduce_high_severity',
                'title': 'Multiple High-Severity Alerts',
                'description': f'You have {severity_counts["high"]} high-severity alerts in the last 30 days. Investigate and remediate.',
                'action': 'Review high alerts',
                'priority': 90,
                'type': 'alert_pattern',
                'icon': '⛔'
            })
    
    def _recommend_based_on_custom_lists(self):
        """Recommend creating or updating custom lists"""
        existing_lists = CustomList.query.filter_by(user_id=self.user.id).all()
        
        if not existing_lists:
            self.recommendations.append({
                'id': 'create_whitelist',
                'title': 'Create a Whitelist',
                'description': 'Create a whitelist of trusted sources to reduce false positives and improve scan efficiency.',
                'action': 'Create whitelist',
                'priority': 65,
                'type': 'custom_lists',
                'icon': '✅'
            })
        
        # Check if user has both whitelist and blocklist
        has_whitelist = any(l.list_type == 'whitelist' for l in existing_lists)
        has_blocklist = any(l.list_type == 'blocklist' for l in existing_lists)
        
        if has_whitelist and not has_blocklist:
            self.recommendations.append({
                'id': 'create_blocklist',
                'title': 'Create a Blocklist',
                'description': 'Complement your whitelist with a blocklist of known malicious sources for enhanced protection.',
                'action': 'Create blocklist',
                'priority': 60,
                'type': 'custom_lists',
                'icon': '🔐'
            })
    
    def get_top_recommendations(self, limit=5):
        """Get top N recommendations"""
        if not self.recommendations:
            self.generate_recommendations()
        return self.recommendations[:limit]
    
    def get_recommendations_by_type(self, recommendation_type):
        """Get recommendations filtered by type"""
        if not self.recommendations:
            self.generate_recommendations()
        return [r for r in self.recommendations if r['type'] == recommendation_type]
    
    def get_actionable_recommendations(self):
        """Get recommendations with specific actions that can be taken"""
        if not self.recommendations:
            self.generate_recommendations()
        return [r for r in self.recommendations if 'action' in r and r['priority'] >= 70]


def get_user_recommendations(user, limit=5):
    """Helper function to get recommendations for a user"""
    engine = RecommendationEngine(user)
    recommendations = engine.generate_recommendations()
    return recommendations[:limit]
