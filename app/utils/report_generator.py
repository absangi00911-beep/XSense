"""
Report generation module
"""
from datetime import datetime
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak, Image
from reportlab.lib import colors
import csv
import json
import io

class PDFReportGenerator:
    """Generate PDF reports"""
    
    def generate(self, user, scans):
        """Generate PDF report"""
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=A4)
        elements = []
        styles = getSampleStyleSheet()
        
        # Title
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#1a1a1a'),
            spaceAfter=30,
            alignment=1
        )
        elements.append(Paragraph('Threat Detection Report', title_style))
        elements.append(Spacer(1, 12))
        
        # Report metadata
        metadata_style = ParagraphStyle('metadata', parent=styles['Normal'], fontSize=10)
        elements.append(Paragraph(f'<b>User:</b> {user.username}', metadata_style))
        elements.append(Paragraph(f'<b>Generated:</b> {datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")}', metadata_style))
        elements.append(Paragraph(f'<b>Total Scans:</b> {len(scans)}', metadata_style))
        elements.append(Spacer(1, 20))
        
        # Summary statistics
        safe_count = len([s for s in scans if s.category == 'Safe'])
        suspicious_count = len([s for s in scans if s.category == 'Suspicious'])
        malicious_count = len([s for s in scans if s.category == 'Malicious'])
        
        summary_data = [
            ['Category', 'Count', 'Percentage'],
            ['Safe', str(safe_count), f'{100*safe_count/len(scans):.1f}%' if scans else '0%'],
            ['Suspicious', str(suspicious_count), f'{100*suspicious_count/len(scans):.1f}%' if scans else '0%'],
            ['Malicious', str(malicious_count), f'{100*malicious_count/len(scans):.1f}%' if scans else '0%'],
        ]
        
        summary_table = Table(summary_data)
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#003366')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.grey),
        ]))
        
        elements.append(summary_table)
        elements.append(Spacer(1, 20))
        elements.append(Paragraph('<b>Detailed Scan Results</b>', styles['Heading2']))
        elements.append(Spacer(1, 12))
        
        # Scan details table
        if scans:
            scan_data = [['ID', 'Type', 'Target', 'Score', 'Category', 'Date']]
            
            for scan in scans[:50]:  # Limit to 50 scans per page
                scan_data.append([
                    str(scan.id),
                    scan.scan_type,
                    scan.target[:30],
                    f'{scan.threat_score:.0f}%',
                    scan.category,
                    scan.created_at.strftime('%Y-%m-%d %H:%M')
                ])
            
            scan_table = Table(scan_data)
            scan_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#003366')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 9),
                ('GRID', (0, 0), (-1, -1), 1, colors.grey),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.lightgrey])
            ]))
            
            elements.append(scan_table)
        
        elements.append(Spacer(1, 20))
        elements.append(Paragraph(f'<i>Report generated on {datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")}</i>', styles['Normal']))
        
        # Build PDF
        doc.build(elements)
        buffer.seek(0)
        return buffer.getvalue()

class CSVReportGenerator:
    """Generate CSV reports"""
    
    def generate(self, scans):
        """Generate CSV report"""
        output = io.StringIO()
        writer = csv.writer(output)
        
        # Headers
        writer.writerow(['ID', 'Scan Type', 'Target', 'Threat Score', 'Category', 'Created At', 'Threats'])
        
        # Rows
        for scan in scans:
            threats = ', '.join(scan.get_threats()) if scan.get_threats() else 'None'
            writer.writerow([
                scan.id,
                scan.scan_type,
                scan.target,
                f'{scan.threat_score:.2f}',
                scan.category,
                scan.created_at.isoformat(),
                threats
            ])
        
        return output.getvalue()

class JSONReportGenerator:
    """Generate JSON reports"""
    
    def generate(self, scans):
        """Generate JSON report"""
        report_data = {
            'metadata': {
                'generated': datetime.utcnow().isoformat(),
                'total_scans': len(scans),
                'safe_count': len([s for s in scans if s.category == 'Safe']),
                'suspicious_count': len([s for s in scans if s.category == 'Suspicious']),
                'malicious_count': len([s for s in scans if s.category == 'Malicious'])
            },
            'scans': []
        }
        
        for scan in scans:
            report_data['scans'].append({
                'id': scan.id,
                'scan_type': scan.scan_type,
                'target': scan.target,
                'threat_score': scan.threat_score,
                'category': scan.category,
                'threats': scan.get_threats(),
                'details': scan.get_details(),
                'created_at': scan.created_at.isoformat()
            })
        
        return json.dumps(report_data, indent=2, default=str)
