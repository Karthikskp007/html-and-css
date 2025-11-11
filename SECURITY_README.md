# 🛡️ Android Security Threat Analyzer

A comprehensive full-stack security analysis tool designed to detect potential hacker attacks on Android devices by analyzing emails, URLs, and IP addresses for threats.

## 🌟 Features

### 1. **Email Security Checker**
- Validates email format
- Checks domain existence via MX records
- Detects suspicious patterns (temp, fake, spam, etc.)
- Provides breach check recommendations
- Risk level assessment

### 2. **URL Security Analyzer**
- HTTPS protocol verification
- Phishing pattern detection
- Domain age analysis
- URL shortener detection
- Suspicious keyword identification
- IP address vs domain name checking
- WHOIS domain information lookup

### 3. **IP Address Threat Intelligence**
- IP format validation
- Geolocation tracking (Country, City, ISP)
- Private vs Public IP detection
- Reverse DNS lookup
- Threat indicator analysis
- Suspicious hostname pattern detection

### 4. **Comprehensive Analysis**
- Run all checks simultaneously
- Detailed threat summary
- Risk level categorization (Low, Medium, High)
- Actionable security recommendations

## 🚀 Installation & Setup

### Prerequisites
- Python 3.8 or higher
- pip (Python package manager)
- Modern web browser

### Step 1: Install Python Dependencies

```bash
pip install -r requirements.txt
```

This will install:
- Flask (Web framework)
- Flask-CORS (Cross-origin resource sharing)
- Requests (HTTP library)
- dnspython (DNS toolkit)
- python-whois (WHOIS lookup)

### Step 2: Start the Backend API Server

```bash
python api_server.py
```

The API server will start on `http://localhost:5000`

### Step 3: Open the Web Interface

Open `security-app.html` in your web browser:

```bash
# On Linux/Mac
open security-app.html

# Or simply double-click the file
```

## 📖 Usage Guide

### Command Line Interface (CLI)

Run the standalone Python script:

```bash
python security_checker.py
```

You'll see a menu with options:
1. Check Email Security
2. Check URL Security
3. Check IP Address Security
4. Run All Checks
5. View Summary Report
6. Exit

### Web Interface

1. **Select Check Type**: Choose from Email, URL, IP, or Check All
2. **Enter Information**: Input the data you want to analyze
3. **View Results**: Get detailed security analysis with risk levels
4. **Follow Recommendations**: Act on security suggestions

### API Endpoints

The Flask API provides the following endpoints:

#### Health Check
```bash
GET /api/health
```

#### Email Check
```bash
POST /api/check/email
Content-Type: application/json

{
  "email": "user@example.com"
}
```

#### URL Check
```bash
POST /api/check/url
Content-Type: application/json

{
  "url": "https://example.com"
}
```

#### IP Check
```bash
POST /api/check/ip
Content-Type: application/json

{
  "ip": "8.8.8.8"
}
```

#### All Checks
```bash
POST /api/check/all
Content-Type: application/json

{
  "email": "user@example.com",
  "url": "https://example.com",
  "ip": "8.8.8.8"
}
```

## 🔍 Example Usage

### Example 1: Check Suspicious Email
```python
from security_checker import SecurityAnalyzer

analyzer = SecurityAnalyzer()
result = analyzer.check_email_security("suspicious@temp-mail.com")
print(f"Risk Level: {result['risk_level']}")
```

### Example 2: Analyze Phishing URL
```python
analyzer = SecurityAnalyzer()
result = analyzer.check_url_security("http://paypal-verify.suspicious.com/login")
print(f"Suspicious Indicators: {result['suspicious_indicators']}")
```

### Example 3: Check IP Address
```python
analyzer = SecurityAnalyzer()
result = analyzer.check_ip_security("8.8.8.8")
print(f"Location: {result['geolocation']['city']}, {result['geolocation']['country']}")
```

## 🛡️ Security Features Explained

### Risk Levels
- **LOW**: No significant threats detected
- **MEDIUM**: Some suspicious patterns found, caution advised
- **HIGH**: Multiple threat indicators, immediate action recommended
- **UNKNOWN**: Unable to determine risk level

### Threat Indicators

#### Email Threats
- Invalid email format
- Non-existent domain
- Suspicious keywords (temp, fake, spam)
- Disposable email services

#### URL Threats
- No HTTPS encryption
- Suspicious keywords in path
- IP address instead of domain
- Excessive subdomains
- Very new domains (< 30 days)
- URL shorteners

#### IP Threats
- Suspicious IP ranges
- Malicious hostname patterns
- Proxy/VPN/Tor indicators
- No reverse DNS

## 🔧 Customization

### Adding Custom Threat Patterns

Edit `security_checker.py` and modify the pattern lists:

```python
# Email patterns
suspicious_patterns = ['temp', 'fake', 'spam', 'trash', 'disposable', 'your-pattern']

# URL patterns
suspicious_keywords = ['login', 'verify', 'account', 'your-keyword']

# Hostname patterns
suspicious_terms = ['spam', 'proxy', 'vpn', 'tor', 'your-term']
```

### Integrating External APIs

For production use, integrate with:
- **HaveIBeenPwned API** for breach checking
- **VirusTotal API** for URL/IP reputation
- **AbuseIPDB** for IP threat intelligence
- **Google Safe Browsing API** for phishing detection

## 📊 Understanding Results

### Email Check Results
```json
{
  "email": "user@example.com",
  "valid_format": true,
  "domain_exists": true,
  "risk_level": "low",
  "recommendations": ["Regularly check your email on haveibeenpwned.com"]
}
```

### URL Check Results
```json
{
  "url": "https://example.com",
  "protocol": "https",
  "domain": "example.com",
  "domain_age_days": 365,
  "suspicious_indicators": [],
  "risk_level": "low"
}
```

### IP Check Results
```json
{
  "ip": "8.8.8.8",
  "geolocation": {
    "country": "United States",
    "city": "Mountain View",
    "isp": "Google LLC"
  },
  "is_private": false,
  "risk_level": "low"
}
```

## 🚨 Important Security Notes

1. **This tool is for educational and analysis purposes**
2. Always verify results with multiple sources
3. Keep the tool updated with latest threat patterns
4. Use HTTPS for all web communications
5. Never share sensitive information through suspicious channels
6. Regularly update your Android device and apps
7. Use strong, unique passwords for all accounts
8. Enable two-factor authentication (2FA)

## 🤝 Best Practices for Android Security

1. **Email Security**
   - Don't click links in suspicious emails
   - Verify sender addresses carefully
   - Use email filtering and spam protection
   - Check for email breaches regularly

2. **URL Safety**
   - Always check for HTTPS
   - Verify domain names match official sites
   - Avoid clicking shortened URLs from unknown sources
   - Use browser security extensions

3. **Network Security**
   - Avoid public WiFi for sensitive transactions
   - Use VPN on untrusted networks
   - Monitor connected devices
   - Check app permissions regularly

## 📝 Troubleshooting

### API Server Won't Start
```bash
# Check if port 5000 is already in use
lsof -i :5000

# Kill the process if needed
kill -9 <PID>

# Or use a different port
python api_server.py --port 5001
```

### DNS Resolution Errors
```bash
# Install/update dnspython
pip install --upgrade dnspython
```

### WHOIS Lookup Failures
```bash
# Install/update python-whois
pip install --upgrade python-whois
```

### CORS Errors in Browser
- Make sure Flask-CORS is installed
- Check that API server is running
- Verify the API_BASE_URL in security-app.html

## 🔄 Updates and Maintenance

Keep your security tool updated:

```bash
# Update Python packages
pip install --upgrade -r requirements.txt

# Pull latest threat patterns
git pull origin main
```

## 📄 License

This project is provided as-is for educational and security analysis purposes.

## 🙏 Acknowledgments

- Uses public APIs for geolocation (ip-api.com)
- DNS resolution via dnspython
- WHOIS data via python-whois
- Built with Flask and Tailwind CSS

## 📞 Support

For issues or questions:
1. Check the troubleshooting section
2. Review the example usage
3. Ensure all dependencies are installed
4. Verify API server is running

---

**Stay Safe! 🛡️ Always verify suspicious activity and keep your Android device secure.**
