# Phishing URL & Email Header Checker

A Streamlit web application designed to analyze URLs for potential phishing indicators and evaluate email headers for spoofing risks.

## Features

- **URL Risk Analysis:** Checks for HTTPS usage, direct IP addresses, unusual URL length, and suspicious characters.
- **Email Spoofing Detection:** Identifies domain mismatches between `From` and `Reply-To` headers, and inspects SPF and DKIM authentication results.

## How to Run

1. **Clone the repository** (or download/upload the project files):
   ```bash
   git clone [https://github.com/](https://github.com/)<your-username>/phishing-detector-app.git
   cd phishing-detector-app
