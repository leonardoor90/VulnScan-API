markdown

# 🔒 VulnScan - Web Security Vulnerability Scanner

[![Live Demo](https://img.shields.io/badge/demo-live-brightgreen)](https://vulnscanapi-front.web.app)
[![Backend API](https://img.shields.io/badge/API-cloud--run-blue)](https://vulnscan-api-728949216343.us-central1.run.app/docs)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A full-stack web application for automated security vulnerability scanning. Analyze websites for security headers, SSL configurations, and common vulnerabilities in real-time.

## 🚀 Live Demo

- **Frontend**: https://vulnscanapi-front.web.app
- **Backend API**: https://vulnscan-api-728949216343.us-central1.run.app/docs

## ✨ Features

- **🔍 Security Headers Analysis** - Check for missing security headers (CSP, HSTS, X-Frame-Options, etc.)
- **📊 Vulnerability Scoring** - Automatic security score calculation (0-100)
- **⚡ Real-time Scanning** - Instant analysis with detailed recommendations
- **🎯 Severity Classification** - Critical, High, Medium, Low vulnerability levels
- **📱 Responsive Design** - Modern UI built with Tailwind CSS
- **🔧 RESTful API** - Fully documented API with FastAPI
- **☁️ Cloud Native** - Deployed on Google Cloud Run + Firebase Hosting

## 🛠️ Tech Stack

### Frontend
- **Next.js 14** - React framework with App Router
- **TypeScript** - Type safety and better development experience
- **Tailwind CSS** - Utility-first CSS framework
- **Component Architecture** - Reusable React components

### Backend
- **FastAPI** - Modern Python web framework
- **Python 3.11** - Async/await for performance
- **aiohttp** - Async HTTP client for security scanning
- **Pydantic** - Data validation and settings management

### Deployment & Infrastructure
- **Google Cloud Run** - Backend container deployment
- **Firebase Hosting** - Frontend static hosting
- **Docker** - Containerization
- **Cloud Build** - CI/CD pipelines
- **Container Registry** - Docker image storage

## 🏗️ Architecture

┌─────────────────┐ ┌──────────────────┐ ┌─────────────────┐
│ Frontend │ │ Firebase │ │ Cloud Run │
│ (Next.js) │◄──►│ Hosting │◄──►│ (FastAPI) │
└─────────────────┘ └──────────────────┘ └─────────────────┘
│ │
┌────┴────┐ ┌─────┴─────┐
│ User │ │ Security │
│ Browser │ │ Scanner │
└─────────┘ └───────────┘
text


### Data Flow
1. User submits URL via React frontend
2. Frontend calls FastAPI backend via REST
3. Backend performs security analysis asynchronously
4. Results are processed and returned to frontend
5. Frontend displays comprehensive security report

## 🚀 Quick Start

### Prerequisites
- Node.js 18+
- Python 3.11+
- Google Cloud CLI
- Firebase CLI

### Local Development

1. **Clone the repository**
```bash
git clone https://github.com/yourusername/vulnscan-api.git
cd vulnscan-api

    Backend Setup

bash

cd backend
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000

    Frontend Setup

bash

cd frontend
npm install
npm run dev

    Access the application

    Frontend: http://localhost:3000

    API Docs: http://localhost:8000/docs

📁 Project Structure
text

vulnscan-api/
├── backend/
│   ├── app/
│   │   ├── main.py                 # FastAPI application entry point
│   │   ├── models/                 # Pydantic models
│   │   └── services/
│   │       └── security_scanner.py # Core security scanning logic
│   ├── Dockerfile                  # Container configuration
│   ├── Dockerfile.prod             # Production Docker configuration
│   ├── requirements.txt            # Python dependencies
│   ├── cloudbuild.yaml            # Google Cloud Build configuration
│   └── .dockerignore              # Docker ignore file
├── frontend/
│   ├── src/
│   │   ├── app/
│   │   │   ├── page.tsx            # Main application page
│   │   │   ├── layout.tsx          # Root layout component
│   │   │   └── globals.css         # Global styles
│   │   └── components/
│   │       ├── SecurityScoreCard.tsx  # Security score display
│   │       ├── VulnerabilityList.tsx  # Vulnerabilities list
│   │       ├── SecurityHeadersPanel.tsx # Headers analysis
│   │       └── Accordion.tsx       # Collapsible sections
│   ├── public/                     # Static assets
│   ├── next.config.ts              # Next.js configuration
│   ├── tailwind.config.js          # Tailwind CSS configuration
│   ├── postcss.config.mjs          # PostCSS configuration
│   ├── firebase.json              # Firebase Hosting configuration
│   └── .firebaserc                # Firebase project configuration
├── .gitignore                      # Git ignore rules
└── README.md                       # Project documentation

🔧 API Endpoints
Core Endpoints
Method	Endpoint	Description	Parameters
POST	/api/v1/scan	Start security scan	url, scan_type
GET	/api/v1/scan/{scan_id}	Get scan results	scan_id
GET	/api/v1/health	Health check	-
GET	/docs	Interactive API documentation	-
GET	/api/v1/info	API information	-
Example Request
bash

curl -X POST "https://vulnscan-api-728949216343.us-central1.run.app/api/v1/scan" \
  -H "Content-Type: application/json" \
  -d '{
    "url": "http://testphp.vulnweb.com",
    "scan_type": "full"
  }'

Example Response
json

{
  "scan_id": "85b28baf-8294-41d8-81cc-81a41e0d515a",
  "url": "http://testphp.vulnweb.com",
  "status": "completed",
  "score": 35,
  "vulnerabilities": {
    "critical": 0,
    "high": 2,
    "medium": 4,
    "low": 0
  },
  "vulnerabilities_list": [
    {
      "type": "Missing Content-Security-Policy Header",
      "severity": "high",
      "description": "Protege contra ataques XSS controlando quais recursos podem ser carregados.",
      "recommendation": "Adicione: Content-Security-Policy: default-src 'self'",
      "cvss_score": 7.0
    }
  ],
  "security_headers": [
    {
      "name": "Content-Security-Policy",
      "value": null,
      "status": "missing",
      "description": "Protege contra ataques XSS controlando quais recursos podem ser carregados.",
      "recommendation": "Adicione: Content-Security-Policy: default-src 'self'",
      "importance": "high"
    }
  ]
}

🧪 Testing
Test URLs

Use these URLs to see different security levels:
URL	Security Level	Expected Score	Description
http://testphp.vulnweb.com	🟥 Vulnerable	~35	Educational site with multiple security issues
http://testhtml5.vulnweb.com	🟨 Moderate	~50	Modern site with some security headers
http://demo.testfire.net	🟩 Secure	~70	Banking demo with better security
https://google.com	🟦 Very Secure	~85	Enterprise-grade security
Security Headers Analyzed

    Content-Security-Policy (High importance)

    Strict-Transport-Security (High importance)

    X-Frame-Options (Medium importance)

    X-Content-Type-Options (Medium importance)

    Referrer-Policy (Low importance)

    Permissions-Policy (Medium importance)

🚀 Deployment
Backend Deployment (Google Cloud Run)

    Build and push container

bash

cd backend
gcloud builds submit --tag gcr.io/your-project/vulnscan-api

    Deploy to Cloud Run

bash

gcloud run deploy vulnscan-api \
  --image gcr.io/your-project/vulnscan-api \
  --platform managed \
  --region us-central1 \
  --allow-unauthenticated \
  --memory 512Mi \
  --cpu 1

Frontend Deployment (Firebase Hosting)

    Build Next.js application

bash

cd frontend
npm run build

    Deploy to Firebase

bash

firebase deploy

Environment Variables

Frontend (.env.local)
env

NEXT_PUBLIC_API_URL=https://your-api-url.a.run.app

Backend Environment

    Set via Google Cloud Run environment variables

    Or via .env file for local development

🔒 Security Features
Implemented Security Measures

    CORS Configuration - Properly configured for production domains

    Input Validation - URL validation and sanitization

    Rate Limiting - Built-in protection against abuse

    Error Handling - Secure error messages without information leakage

    HTTPS Enforcement - All production traffic over SSL/TLS

Scanning Capabilities

    HTTP Headers Analysis - Comprehensive security headers check

    SSL/TLS Verification - Basic certificate validation for HTTPS sites

    Configuration Assessment - Weak configuration detection

    Risk Scoring - Automated risk assessment and prioritization

🤝 Contributing

We welcome contributions! Please see our contributing guidelines:

    Fork the repository

    Create a feature branch

bash

git checkout -b feature/amazing-feature

    Commit your changes

bash

git commit -m 'Add some amazing feature'

    Push to the branch

bash

git push origin feature/amazing-feature

    Open a Pull Request

Development Guidelines

    Follow TypeScript best practices

    Write comprehensive docstrings for Python code

    Include appropriate error handling

    Update documentation for new features

    Test with multiple URL examples

🐛 Troubleshooting
Common Issues

CORS Errors

    Ensure backend CORS configuration includes your frontend domain

    Check that URLs are properly formatted with http:// or https://

Build Failures

    Verify Node.js and Python versions match requirements

    Clear Next.js cache: rm -rf .next

    Reinstall dependencies: npm install / pip install -r requirements.txt

Deployment Issues

    Check Google Cloud project permissions

    Verify Firebase project configuration

    Review Cloud Build logs for detailed error information

📄 License

This project is licensed under the MIT License - see the LICENSE file for details.
🙏 Acknowledgments

    OWASP - For security guidelines and best practices

    Acunetix - For providing educational test sites

    Google Cloud - For the generous free tier and excellent documentation

    Firebase - For seamless static hosting solutions

    Next.js Team - For the amazing React framework

    FastAPI - For the modern Python API framework

📞 Support

If you encounter any issues or have questions:

    Check the API Documentation: https://vulnscan-api-728949216343.us-central1.run.app/docs

    Review Existing Issues on GitHub

    Create a New Issue with detailed information about your problem

🔮 Future Enhancements

    Advanced SSL/TLS analysis

    Technology stack detection

    Historical scan comparisons

    User authentication and scan history

    API rate limiting and usage quotas

    Additional vulnerability checks (XSS, SQLi)

    Export functionality (PDF reports)

    Mobile application

<div align="center">

Built with ❤️ for the security community

Live Demo • API Docs • Report Bug
</div> ```