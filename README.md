# CYBERDUDEBIVASH Cloud Sentinel

**Production-Grade Cloud Misconfiguration Scanner**  
Copyright © 2026 Cyberdudebivash Authority  
All rights reserved. Proprietary software.

Developed by Bivash Kumar N.  
Contact: iambivash@cyberdudebivash.com  
Website: https://cyberdudebivash.com

### Overview
Highly secure, multi-cloud scanner for detecting misconfigurations (public storage, over-priv IAM, open ports, etc.). Zero-trust design, env-var configs, encrypted reports, production deployable via Docker.

### Features
- AWS S3 public bucket detection (expandable to more)
- JSON/PDF reports with IST timestamps
- Optional encryption
- Multi-cloud ready (AWS/Azure/GCP)
- Secure: No hardcodes, validation everywhere

### Installation
```bash
pip install -r requirements.txt
Usage
Bash# Set env vars
export AWS_ACCESS_KEY_ID=yourkey
export AWS_SECRET_ACCESS_KEY=yoursecret
export CLOUD_PROVIDER=aws
export REGION=us-east-1
export ENCRYPT_REPORTS=true
export ENCRYPTION_KEY=your_generated_key_base64  # Fernet.generate_key()

python main.py --output report.json --pdf
Security & Deployment

Deploy instantly: Use Docker for customer production sites.
Never share production creds — tool uses env vars only.
Production-grade: Error-resilient, threaded scans (add concurrent.futures for parallelism).