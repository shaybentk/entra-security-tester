"""
Report Formatters

This module provides formatters for generating security reports in various formats:
- JSON (machine-readable)
- Markdown (human-readable documentation)
- HTML (interactive dashboard with charts)
- CSV (spreadsheet analysis)
"""

import csv
import json
from abc import ABC, abstractmethod
from datetime import datetime
from io import StringIO
from typing import Dict, Any, List
from html import escape


class ReportFormatter(ABC):
    """Abstract base class for report formatters"""
    
    @abstractmethod
    def format(self, report_data: Dict[str, Any]) -> str:
        """
        Format report data into output string.
        
        Args:
            report_data: Complete report data dictionary
            
        Returns:
            Formatted report as string
        """
        pass


class JSONFormatter(ReportFormatter):
    """JSON formatter for machine-readable reports"""
    
    def __init__(self, indent: int = 2, sort_keys: bool = True):
        """
        Initialize JSON formatter.
        
        Args:
            indent: JSON indentation level
            sort_keys: Whether to sort dictionary keys
        """
        self.indent = indent
        self.sort_keys = sort_keys
    
    def format(self, report_data: Dict[str, Any]) -> str:
        """Format report as JSON"""
        # Add generation timestamp
        report_data["generated_at"] = datetime.utcnow().isoformat()
        report_data["format_version"] = "1.0"
        
        return json.dumps(report_data, indent=self.indent, sort_keys=self.sort_keys, default=str)


class MarkdownFormatter(ReportFormatter):
    """Markdown formatter for human-readable reports"""
    
    def format(self, report_data: Dict[str, Any]) -> str:
        """Format report as Markdown"""
        lines = []
        
        # Title and metadata
        lines.append("# Security Assessment Report\n")
        lines.append(f"**Generated:** {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}\n")
        
        metadata = report_data["metadata"]
        summary = report_data["summary"]
        findings = report_data["findings"]
        
        # Metadata section
        lines.append("## Scan Metadata\n")
        lines.append(f"- **Scan ID:** `{metadata['scan_id']}`")
        lines.append(f"- **Target:** {metadata['target']}")
        lines.append(f"- **Scan Type:** {metadata['scan_type']}")
        lines.append(f"- **Start Time:** {metadata['start_time']}")
        lines.append(f"- **Duration:** {metadata['duration_seconds']:.2f} seconds")
        lines.append(f"- **Scanner Version:** {metadata['scanner_version']}")
        if metadata['operator']:
            lines.append(f"- **Operator:** {metadata['operator']}")
        if metadata['modules_executed']:
            lines.append(f"- **Modules Executed:** {', '.join(metadata['modules_executed'])}")
        lines.append("")
        
        # Executive Summary
        lines.append("## Executive Summary\n")
        lines.append(f"This security assessment identified **{summary['total_findings']} findings** ")
        lines.append(f"with a composite risk score of **{summary['risk_score']:.1f}/100**.\n")
        
        # Risk level assessment
        risk_level = self._get_risk_level(summary['risk_score'])
        lines.append(f"**Overall Risk Level:** {risk_level}\n")
        
        # Severity breakdown
        lines.append("### Findings by Severity\n")
        lines.append("| Severity | Count |")
        lines.append("|----------|-------|")
        sev = summary['severity_breakdown']
        lines.append(f"| 🔴 CRITICAL | {sev['critical']} |")
        lines.append(f"| 🟠 HIGH | {sev['high']} |")
        lines.append(f"| 🟡 MEDIUM | {sev['medium']} |")
        lines.append(f"| 🟢 LOW | {sev['low']} |")
        lines.append(f"| 🔵 INFO | {sev['info']} |")
        lines.append(f"| **TOTAL** | **{sev['total']}** |")
        lines.append("")
        
        # Category breakdown
        if summary['category_breakdown']:
            lines.append("### Findings by Category\n")
            lines.append("| Category | Count |")
            lines.append("|----------|-------|")
            for category, count in sorted(summary['category_breakdown'].items(), key=lambda x: x[1], reverse=True):
                lines.append(f"| {category} | {count} |")
            lines.append("")
        
        # Top CWEs
        if summary.get('top_cwes'):
            lines.append("### Top CWE Vulnerabilities\n")
            lines.append("| CWE | Count |")
            lines.append("|-----|-------|")
            for cwe_data in summary['top_cwes'][:5]:
                lines.append(f"| {cwe_data['cwe']} | {cwe_data['count']} |")
            lines.append("")
        
        # Statistics
        lines.append("### Scan Statistics\n")
        lines.append(f"- **Unique Targets:** {summary['unique_targets']}")
        lines.append(f"- **Unique Tenants:** {summary['unique_tenants']}")
        lines.append(f"- **Unique Applications:** {summary['unique_apps']}")
        lines.append("")
        
        # Detailed findings by severity
        lines.append("---\n")
        lines.append("## Detailed Findings\n")
        
        # Group findings by severity
        critical = [f for f in findings if f['severity'] == 'CRITICAL']
        high = [f for f in findings if f['severity'] == 'HIGH']
        medium = [f for f in findings if f['severity'] == 'MEDIUM']
        low = [f for f in findings if f['severity'] == 'LOW']
        info = [f for f in findings if f['severity'] == 'INFO']
        
        # Critical findings
        if critical:
            lines.append("### 🔴 Critical Findings\n")
            for idx, finding in enumerate(critical, 1):
                lines.extend(self._format_finding_md(finding, idx))
        
        # High findings
        if high:
            lines.append("### 🟠 High Severity Findings\n")
            for idx, finding in enumerate(high, 1):
                lines.extend(self._format_finding_md(finding, idx))
        
        # Medium findings
        if medium:
            lines.append("### 🟡 Medium Severity Findings\n")
            for idx, finding in enumerate(medium, 1):
                lines.extend(self._format_finding_md(finding, idx))
        
        # Low findings
        if low:
            lines.append("### 🟢 Low Severity Findings\n")
            for idx, finding in enumerate(low, 1):
                lines.extend(self._format_finding_md(finding, idx))
        
        # Info findings
        if info:
            lines.append("### 🔵 Informational Findings\n")
            for idx, finding in enumerate(info, 1):
                lines.extend(self._format_finding_md(finding, idx))
        
        return "\n".join(lines)
    
    def _get_risk_level(self, risk_score: float) -> str:
        """Get risk level from risk score"""
        if risk_score >= 75:
            return "🔴 **CRITICAL**"
        elif risk_score >= 50:
            return "🟠 **HIGH**"
        elif risk_score >= 25:
            return "🟡 **MEDIUM**"
        else:
            return "🟢 **LOW**"
    
    def _format_finding_md(self, finding: Dict[str, Any], idx: int) -> List[str]:
        """Format a single finding as Markdown"""
        lines = []
        
        lines.append(f"#### {idx}. {finding['title']}\n")
        lines.append(f"**Finding ID:** `{finding['id']}`  ")
        lines.append(f"**Category:** {finding['category']}  ")
        lines.append(f"**Status:** {finding['status']}  ")
        lines.append(f"**Confidence:** {finding['confidence']*100:.0f}%  ")
        
        if finding.get('target_url'):
            lines.append(f"**Target:** {finding['target_url']}  ")
        
        if finding.get('tenant_id'):
            lines.append(f"**Tenant ID:** `{finding['tenant_id']}`  ")
        
        if finding.get('cvss_score'):
            lines.append(f"**CVSS Score:** {finding['cvss_score']}  ")
        
        if finding.get('cwe_ids'):
            lines.append(f"**CWE:** {', '.join(finding['cwe_ids'])}  ")
        
        lines.append("")
        lines.append(f"**Description:**  ")
        lines.append(f"{finding['description']}\n")
        
        if finding.get('impact_description'):
            lines.append(f"**Impact:**  ")
            lines.append(f"{finding['impact_description']}\n")
        
        if finding.get('affected_components'):
            lines.append(f"**Affected Components:**")
            for comp in finding['affected_components']:
                lines.append(f"- {comp}")
            lines.append("")
        
        # Remediation
        if finding.get('remediation'):
            rem = finding['remediation']
            lines.append(f"**Remediation:**  ")
            lines.append(f"{rem['summary']}\n")
            
            if rem.get('detailed_steps'):
                lines.append(f"**Steps:**")
                for step in rem['detailed_steps']:
                    lines.append(f"1. {step}")
                lines.append("")
            
            if rem.get('references'):
                lines.append(f"**References:**")
                for ref in rem['references']:
                    lines.append(f"- {ref}")
                lines.append("")
        
        lines.append("---\n")
        return lines


class HTMLFormatter(ReportFormatter):
    """HTML formatter for interactive dashboard reports"""
    
    def format(self, report_data: Dict[str, Any]) -> str:
        """Format report as HTML dashboard"""
        metadata = report_data["metadata"]
        summary = report_data["summary"]
        findings = report_data["findings"]
        
        html_parts = []
        
        # HTML header
        html_parts.append(self._get_html_header())
        
        # Dashboard header
        html_parts.append(f"""
        <div class="header">
            <h1>🛡️ Security Assessment Report</h1>
            <div class="metadata">
                <strong>Target:</strong> {escape(metadata['target'])} | 
                <strong>Scan ID:</strong> {escape(metadata['scan_id'])} | 
                <strong>Duration:</strong> {metadata['duration_seconds']:.2f}s
            </div>
        </div>
        """)
        
        # Risk score card
        risk_level, risk_color = self._get_risk_level_html(summary['risk_score'])
        html_parts.append(f"""
        <div class="risk-score" style="background: linear-gradient(135deg, {risk_color}22, {risk_color}44);">
            <h2>Risk Score</h2>
            <div class="score" style="color: {risk_color};">{summary['risk_score']:.1f}</div>
            <div class="risk-level" style="color: {risk_color};">{risk_level}</div>
        </div>
        """)
        
        # Summary cards
        sev = summary['severity_breakdown']
        html_parts.append(f"""
        <div class="summary-cards">
            <div class="card critical">
                <h3>Critical</h3>
                <div class="count">{sev['critical']}</div>
            </div>
            <div class="card high">
                <h3>High</h3>
                <div class="count">{sev['high']}</div>
            </div>
            <div class="card medium">
                <h3>Medium</h3>
                <div class="count">{sev['medium']}</div>
            </div>
            <div class="card low">
                <h3>Low</h3>
                <div class="count">{sev['low']}</div>
            </div>
            <div class="card info">
                <h3>Info</h3>
                <div class="count">{sev['info']}</div>
            </div>
        </div>
        """)
        
        # Charts section
        html_parts.append(self._generate_charts_html(summary))
        
        # Findings section
        html_parts.append('<div class="findings-section">')
        html_parts.append('<h2>Detailed Findings</h2>')
        
        # Group by severity
        for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
            severity_findings = [f for f in findings if f['severity'] == severity]
            if severity_findings:
                html_parts.append(self._format_severity_section_html(severity, severity_findings))
        
        html_parts.append('</div>')
        
        # Footer
        html_parts.append(f"""
        <div class="footer">
            Generated by Entra ID Security Tester v{metadata['scanner_version']} | 
            {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}
        </div>
        """)
        
        # Close HTML
        html_parts.append('</body></html>')
        
        return "\n".join(html_parts)
    
    def _get_html_header(self) -> str:
        """Get HTML header with styles"""
        return """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Assessment Report</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 20px;
            color: #333;
        }
        .header {
            background: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 20px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }
        .header h1 { color: #667eea; margin-bottom: 10px; }
        .metadata { color: #666; font-size: 14px; }
        .risk-score {
            background: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 20px;
            text-align: center;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }
        .score { font-size: 72px; font-weight: bold; margin: 20px 0; }
        .risk-level { font-size: 24px; font-weight: bold; text-transform: uppercase; }
        .summary-cards {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 15px;
            margin-bottom: 20px;
        }
        .card {
            background: white;
            padding: 20px;
            border-radius: 10px;
            text-align: center;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
            border-left: 4px solid;
        }
        .card.critical { border-left-color: #dc143c; }
        .card.high { border-left-color: #ff4500; }
        .card.medium { border-left-color: #ffa500; }
        .card.low { border-left-color: #ffd700; }
        .card.info { border-left-color: #4169e1; }
        .card h3 { font-size: 14px; color: #666; margin-bottom: 10px; }
        .card .count { font-size: 36px; font-weight: bold; }
        .charts { background: white; padding: 30px; border-radius: 10px; margin-bottom: 20px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }
        .findings-section { background: white; padding: 30px; border-radius: 10px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); margin-bottom: 20px; }
        .severity-section { margin: 30px 0; }
        .severity-header {
            padding: 15px;
            border-radius: 5px;
            margin-bottom: 15px;
            font-size: 20px;
            font-weight: bold;
            color: white;
        }
        .severity-header.critical { background: #dc143c; }
        .severity-header.high { background: #ff4500; }
        .severity-header.medium { background: #ffa500; }
        .severity-header.low { background: #ffd700; color: #333; }
        .severity-header.info { background: #4169e1; }
        .finding {
            border: 1px solid #ddd;
            border-radius: 5px;
            padding: 20px;
            margin-bottom: 15px;
            background: #fafafa;
        }
        .finding h4 { color: #333; margin-bottom: 10px; }
        .finding-meta {
            display: flex;
            flex-wrap: wrap;
            gap: 15px;
            margin: 10px 0;
            font-size: 13px;
            color: #666;
        }
        .finding-meta span {
            background: white;
            padding: 5px 10px;
            border-radius: 3px;
        }
        .description { margin: 15px 0; line-height: 1.6; }
        .remediation {
            background: #e8f5e9;
            padding: 15px;
            border-radius: 5px;
            margin-top: 15px;
            border-left: 4px solid #4caf50;
        }
        .remediation h5 { color: #2e7d32; margin-bottom: 10px; }
        .code { background: #f5f5f5; padding: 10px; border-radius: 3px; font-family: monospace; font-size: 12px; overflow-x: auto; }
        .footer {
            text-align: center;
            color: white;
            padding: 20px;
            font-size: 14px;
        }
    </style>
</head>
<body>
"""
    
    def _get_risk_level_html(self, risk_score: float) -> tuple:
        """Get risk level and color from score"""
        if risk_score >= 75:
            return ("CRITICAL", "#dc143c")
        elif risk_score >= 50:
            return ("HIGH", "#ff4500")
        elif risk_score >= 25:
            return ("MEDIUM", "#ffa500")
        else:
            return ("LOW", "#4caf50")
    
    def _generate_charts_html(self, summary: Dict[str, Any]) -> str:
        """Generate charts section"""
        # Simple text-based charts (in production, use Chart.js or similar)
        html = '<div class="charts"><h2>Statistics</h2>'
        
        # Category breakdown
        if summary['category_breakdown']:
            html += '<h3>Findings by Category</h3><ul>'
            for category, count in sorted(summary['category_breakdown'].items(), key=lambda x: x[1], reverse=True):
                html += f'<li><strong>{escape(category)}:</strong> {count}</li>'
            html += '</ul>'
        
        html += f"""
        <h3>Scan Coverage</h3>
        <ul>
            <li><strong>Unique Targets:</strong> {summary['unique_targets']}</li>
            <li><strong>Unique Tenants:</strong> {summary['unique_tenants']}</li>
            <li><strong>Unique Applications:</strong> {summary['unique_apps']}</li>
        </ul>
        """
        
        html += '</div>'
        return html
    
    def _format_severity_section_html(self, severity: str, findings: List[Dict]) -> str:
        """Format findings for a severity level"""
        severity_colors = {
            'CRITICAL': 'critical',
            'HIGH': 'high',
            'MEDIUM': 'medium',
            'LOW': 'low',
            'INFO': 'info',
        }
        
        severity_class = severity_colors.get(severity, 'info')
        
        html = f"""
        <div class="severity-section">
            <div class="severity-header {severity_class}">{severity} - {len(findings)} findings</div>
        """
        
        for finding in findings:
            html += self._format_finding_html(finding)
        
        html += '</div>'
        return html
    
    def _format_finding_html(self, finding: Dict[str, Any]) -> str:
        """Format a single finding as HTML"""
        html = f'<div class="finding">'
        html += f'<h4>{escape(finding["title"])}</h4>'
        
        html += '<div class="finding-meta">'
        html += f'<span><strong>ID:</strong> {escape(finding["id"][:12])}</span>'
        html += f'<span><strong>Category:</strong> {escape(finding["category"])}</span>'
        html += f'<span><strong>Confidence:</strong> {finding["confidence"]*100:.0f}%</span>'
        
        if finding.get('target_url'):
            html += f'<span><strong>Target:</strong> {escape(finding["target_url"][:50])}</span>'
        
        html += '</div>'
        
        html += f'<div class="description">{escape(finding["description"])}</div>'
        
        if finding.get('impact_description'):
            html += f'<div class="description"><strong>Impact:</strong> {escape(finding["impact_description"])}</div>'
        
        # Remediation
        if finding.get('remediation'):
            rem = finding['remediation']
            html += '<div class="remediation">'
            html += '<h5>🔧 Remediation</h5>'
            html += f'<p>{escape(rem["summary"])}</p>'
            
            if rem.get('detailed_steps'):
                html += '<ol>'
                for step in rem['detailed_steps']:
                    html += f'<li>{escape(step)}</li>'
                html += '</ol>'
            
            html += '</div>'
        
        html += '</div>'
        return html


class CSVFormatter(ReportFormatter):
    """CSV formatter for spreadsheet analysis"""
    
    def format(self, report_data: Dict[str, Any]) -> str:
        """Format report as CSV"""
        findings = report_data["findings"]
        
        # Define CSV columns
        columns = [
            'id',
            'severity',
            'category',
            'title',
            'description',
            'status',
            'confidence',
            'target_url',
            'tenant_id',
            'app_id',
            'cvss_score',
            'cwe_ids',
            'impact_description',
            'attack_complexity',
            'discovered_at',
            'remediation_summary',
        ]
        
        output = StringIO()
        writer = csv.DictWriter(output, fieldnames=columns, extrasaction='ignore')
        
        # Write header
        writer.writeheader()
        
        # Write findings
        for finding in findings:
            row = {
                'id': finding['id'],
                'severity': finding['severity'],
                'category': finding['category'],
                'title': finding['title'],
                'description': finding['description'],
                'status': finding['status'],
                'confidence': finding['confidence'],
                'target_url': finding.get('target_url', ''),
                'tenant_id': finding.get('tenant_id', ''),
                'app_id': finding.get('app_id', ''),
                'cvss_score': finding.get('cvss_score', ''),
                'cwe_ids': ','.join(finding.get('cwe_ids', [])),
                'impact_description': finding.get('impact_description', ''),
                'attack_complexity': finding.get('attack_complexity', ''),
                'discovered_at': finding.get('discovered_at', ''),
                'remediation_summary': finding.get('remediation', {}).get('summary', ''),
            }
            writer.writerow(row)
        
        return output.getvalue()
