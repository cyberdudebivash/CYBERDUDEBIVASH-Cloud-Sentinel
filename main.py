# main.py
# CYBERDUDEBIVASH Cloud Sentinel - Cloud Misconfig Scanner
# Copyright © 2026 Cyberdudebivash Authority
# All rights reserved worldwide.
# Author: Bivash Kumar N. (Founder, Cyberdudebivash Authority)
# Contact: iambivash@cyberdudebivash.com
# License: Proprietary – see LICENSE.txt

import os
import json
from typing import Dict, List
import argparse
from datetime import datetime
import pytz
from cryptography.fernet import Fernet
import boto3
from botocore.exceptions import ClientError
from azure.identity import DefaultAzureCredential
from azure.mgmt.storage import StorageManagementClient
from google.cloud import storage
import reportlab.lib.pagesizes as pagesizes
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet

class CyberDudeBivashCloudSentinel:
    def __init__(self):
        self.cloud_provider = os.getenv('CLOUD_PROVIDER', 'aws')  # aws/azure/gcp
        self.region = os.getenv('REGION', 'us-east-1')
        self.encrypt_reports = os.getenv('ENCRYPT_REPORTS', 'false').lower() == 'true'
        self.encryption_key = os.getenv('ENCRYPTION_KEY')  # Generate with Fernet.generate_key()

        if self.encrypt_reports and not self.encryption_key:
            raise ValueError("ENCRYPTION_KEY required for encrypted reports")

    def validate_env(self):
        required = ['AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY'] if self.cloud_provider == 'aws' else []
        for var in required:
            if not os.getenv(var):
                raise ValueError(f"Missing env var: {var}")

    def scan_aws_s3_public(self) -> List[Dict]:
        s3 = boto3.client('s3')
        issues = []
        try:
            buckets = s3.list_buckets()['Buckets']
            for bucket in buckets:
                name = bucket['Name']
                policy = s3.get_bucket_policy_status(Bucket=name)
                if policy.get('PolicyStatus', {}).get('IsPublic', False):
                    issues.append({
                        'issue': f"Public S3 bucket: {name}",
                        'severity': "Critical",
                        'remediation': "Set bucket policy to deny public access"
                    })
        except ClientError as e:
            issues.append({"error": str(e)})
        return issues

    # Add more checks: open security groups, over-privileged IAM, etc.

    def generate_report(self, results: Dict) -> str:
        ist = pytz.timezone('Asia/Kolkata')
        current_time = datetime.now(ist).strftime("%Y-%m-%d %H:%M:%S %Z")
        report = {
            "scanner": "CYBERDUDEBIVASH Cloud Sentinel",
            "timestamp": current_time,
            "results": results
        }
        json_report = json.dumps(report, indent=2)

        if self.encrypt_reports:
            f = Fernet(self.encryption_key.encode())
            return f.encrypt(json_report.encode()).decode()
        return json_report

    def generate_pdf_report(self, results: Dict, output_file: str):
        doc = SimpleDocTemplate(output_file, pagesize=pagesizes.A4)
        styles = getSampleStyleSheet()
        flowables = []
        flowables.append(Paragraph("CYBERDUDEBIVASH Cloud Sentinel Report", styles['Title']))
        flowables.append(Paragraph(f"Generated: {datetime.now(pytz.timezone('Asia/Kolkata')).strftime('%Y-%m-%d %H:%M:%S IST')}", styles['Normal']))
        flowables.append(Spacer(1, 12))
        flowables.append(Paragraph(json.dumps(results, indent=2), styles['Code']))
        doc.build(flowables)

def main():
    parser = argparse.ArgumentParser(description="CYBERDUDEBIVASH Cloud Sentinel - Secure Cloud Misconfig Scanner")
    parser.add_argument('--provider', default='aws', choices=['aws', 'azure', 'gcp'], help="Cloud provider")
    parser.add_argument('--region', default='us-east-1', help="Region to scan")
    parser.add_argument('--output', default='report.json', help="Output report file")
    parser.add_argument('--pdf', action='store_true', help="Generate PDF report instead")

    args = parser.parse_args()

    sentinel = CyberDudeBivashCloudSentinel()
    sentinel.validate_env()

    os.environ['CLOUD_PROVIDER'] = args.provider
    os.environ['REGION'] = args.region

    results = {'aws_s3_public': sentinel.scan_aws_s3_public()}
    # Add more scans here

    report = sentinel.generate_report(results)
    print(report)

    if args.pdf:
        sentinel.generate_pdf_report(results, args.output.replace('.json', '.pdf'))
    else:
        with open(args.output, 'w') as f:
            f.write(report)

if __name__ == "__main__":
    main()