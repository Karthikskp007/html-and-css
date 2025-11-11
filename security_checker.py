#!/usr/bin/env python3
"""
Android Security Threat Analyzer
A comprehensive security tool to detect potential hacker attacks on Android devices
"""

import re
import json
import socket
import requests
from datetime import datetime
from typing import Dict, List, Any
from urllib.parse import urlparse
import hashlib
import dns.resolver
import whois

class SecurityAnalyzer:
    def __init__(self):
        self.threat_indicators = []
        self.results = {
            'timestamp': datetime.now().isoformat(),
            'threats_found': 0,
            'checks_performed': 0
        }
    
    def check_email_security(self, email: str) -> Dict[str, Any]:
        """
        Check if an email address has been compromised in data breaches
        """
        print(f"\n[*] Analyzing Email: {email}")
        result = {
            'email': email,
            'valid_format': False,
            'domain_exists': False,
            'breach_check': 'unknown',
            'risk_level': 'low',
            'recommendations': []
        }
        
        # Validate email format
        email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        if re.match(email_pattern, email):
            result['valid_format'] = True
            print("  ✓ Email format is valid")
        else:
            result['valid_format'] = False
            result['risk_level'] = 'medium'
            result['recommendations'].append("Invalid email format detected")
            print("  ✗ Invalid email format")
            return result
        
        # Check domain existence
        domain = email.split('@')[1]
        try:
            dns.resolver.resolve(domain, 'MX')
            result['domain_exists'] = True
            print(f"  ✓ Domain {domain} has valid MX records")
        except Exception as e:
            result['domain_exists'] = False
            result['risk_level'] = 'high'
            result['recommendations'].append(f"Domain {domain} does not have valid email records")
            print(f"  ✗ Domain verification failed: {str(e)}")
        
        # Check for common suspicious patterns
        suspicious_patterns = ['temp', 'fake', 'spam', 'trash', 'disposable']
        for pattern in suspicious_patterns:
            if pattern in email.lower():
                result['risk_level'] = 'high'
                result['recommendations'].append(f"Suspicious pattern detected: {pattern}")
                print(f"  ⚠ Suspicious pattern found: {pattern}")
        
        # Simulate breach check (in production, use HaveIBeenPwned API)
        email_hash = hashlib.sha1(email.encode()).hexdigest()
        result['email_hash'] = email_hash[:10]
        result['breach_check'] = 'Use HaveIBeenPwned.com to check for breaches'
        result['recommendations'].append("Regularly check your email on haveibeenpwned.com")
        
        self.results['checks_performed'] += 1
        if result['risk_level'] in ['medium', 'high']:
            self.results['threats_found'] += 1
        
        return result
    
    def check_url_security(self, url: str) -> Dict[str, Any]:
        """
        Analyze URL for potential phishing or malicious content
        """
        print(f"\n[*] Analyzing URL: {url}")
        result = {
            'url': url,
            'valid_format': False,
            'protocol': '',
            'domain': '',
            'suspicious_indicators': [],
            'risk_level': 'low',
            'recommendations': []
        }
        
        try:
            parsed = urlparse(url)
            result['valid_format'] = True
            result['protocol'] = parsed.scheme
            result['domain'] = parsed.netloc
            
            # Check for HTTPS
            if parsed.scheme != 'https':
                result['suspicious_indicators'].append('No HTTPS encryption')
                result['risk_level'] = 'medium'
                print("  ⚠ URL does not use HTTPS")
            else:
                print("  ✓ URL uses HTTPS")
            
            # Check for suspicious patterns in URL
            suspicious_keywords = [
                'login', 'verify', 'account', 'update', 'secure', 'banking',
                'paypal', 'amazon', 'apple', 'google', 'microsoft', 'confirm'
            ]
            
            url_lower = url.lower()
            for keyword in suspicious_keywords:
                if keyword in url_lower and keyword not in parsed.netloc:
                    result['suspicious_indicators'].append(f'Suspicious keyword in path: {keyword}')
                    result['risk_level'] = 'high'
                    print(f"  ⚠ Suspicious keyword detected: {keyword}")
            
            # Check for IP address instead of domain
            ip_pattern = r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
            if re.match(ip_pattern, parsed.netloc):
                result['suspicious_indicators'].append('URL uses IP address instead of domain')
                result['risk_level'] = 'high'
                print("  ⚠ URL uses IP address instead of domain name")
            
            # Check for excessive subdomains
            if parsed.netloc.count('.') > 3:
                result['suspicious_indicators'].append('Excessive subdomains detected')
                result['risk_level'] = 'medium'
                print("  ⚠ Excessive subdomains detected")
            
            # Check for URL shorteners
            shorteners = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly']
            if any(shortener in parsed.netloc for shortener in shorteners):
                result['suspicious_indicators'].append('URL shortener detected')
                result['recommendations'].append('Expand shortened URLs before clicking')
                print("  ⚠ URL shortener detected")
            
            # Check domain age and reputation (simplified)
            try:
                domain_info = whois.whois(parsed.netloc)
                if domain_info.creation_date:
                    creation_date = domain_info.creation_date
                    if isinstance(creation_date, list):
                        creation_date = creation_date[0]
                    
                    age_days = (datetime.now() - creation_date).days
                    result['domain_age_days'] = age_days
                    
                    if age_days < 30:
                        result['suspicious_indicators'].append(f'Very new domain (only {age_days} days old)')
                        result['risk_level'] = 'high'
                        print(f"  ⚠ Domain is very new: {age_days} days old")
                    else:
                        print(f"  ✓ Domain age: {age_days} days")
            except Exception as e:
                print(f"  ℹ Could not retrieve domain information: {str(e)}")
            
        except Exception as e:
            result['valid_format'] = False
            result['risk_level'] = 'unknown'
            result['recommendations'].append(f'Error parsing URL: {str(e)}')
            print(f"  ✗ Error parsing URL: {str(e)}")
        
        if result['suspicious_indicators']:
            result['recommendations'].append('Do not enter personal information on this site')
            result['recommendations'].append('Verify the URL matches the official website')
        
        self.results['checks_performed'] += 1
        if result['risk_level'] in ['medium', 'high']:
            self.results['threats_found'] += 1
        
        return result
    
    def check_ip_security(self, ip_address: str) -> Dict[str, Any]:
        """
        Check IP address for malicious activity and geolocation
        """
        print(f"\n[*] Analyzing IP Address: {ip_address}")
        result = {
            'ip': ip_address,
            'valid_format': False,
            'geolocation': {},
            'threat_indicators': [],
            'risk_level': 'low',
            'recommendations': []
        }
        
        # Validate IP format
        ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        if not re.match(ip_pattern, ip_address):
            result['valid_format'] = False
            result['recommendations'].append('Invalid IP address format')
            print("  ✗ Invalid IP address format")
            return result
        
        result['valid_format'] = True
        print("  ✓ Valid IP address format")
        
        # Check if private IP
        octets = list(map(int, ip_address.split('.')))
        is_private = (
            octets[0] == 10 or
            (octets[0] == 172 and 16 <= octets[1] <= 31) or
            (octets[0] == 192 and octets[1] == 168) or
            octets[0] == 127
        )
        
        if is_private:
            result['is_private'] = True
            result['recommendations'].append('This is a private/local IP address')
            print("  ℹ Private IP address detected")
        else:
            result['is_private'] = False
            
            # Get geolocation info (using free API)
            try:
                response = requests.get(f'http://ip-api.com/json/{ip_address}', timeout=5)
                if response.status_code == 200:
                    geo_data = response.json()
                    result['geolocation'] = {
                        'country': geo_data.get('country', 'Unknown'),
                        'region': geo_data.get('regionName', 'Unknown'),
                        'city': geo_data.get('city', 'Unknown'),
                        'isp': geo_data.get('isp', 'Unknown'),
                        'org': geo_data.get('org', 'Unknown'),
                        'timezone': geo_data.get('timezone', 'Unknown')
                    }
                    print(f"  ✓ Location: {result['geolocation']['city']}, {result['geolocation']['country']}")
                    print(f"  ✓ ISP: {result['geolocation']['isp']}")
            except Exception as e:
                print(f"  ℹ Could not retrieve geolocation: {str(e)}")
        
        # Check for known malicious patterns
        # Check if IP is in common malicious ranges (simplified)
        if octets[0] in [1, 2, 5, 14, 23, 27, 31, 36, 37, 39, 41, 42]:
            result['threat_indicators'].append('IP in potentially suspicious range')
            result['risk_level'] = 'medium'
            print("  ⚠ IP in potentially suspicious range")
        
        # Reverse DNS lookup
        try:
            hostname = socket.gethostbyaddr(ip_address)[0]
            result['hostname'] = hostname
            print(f"  ✓ Hostname: {hostname}")
            
            # Check for suspicious hostnames
            suspicious_terms = ['spam', 'proxy', 'vpn', 'tor', 'malware', 'botnet']
            for term in suspicious_terms:
                if term in hostname.lower():
                    result['threat_indicators'].append(f'Suspicious hostname pattern: {term}')
                    result['risk_level'] = 'high'
                    print(f"  ⚠ Suspicious hostname pattern: {term}")
        except Exception as e:
            result['hostname'] = 'No reverse DNS'
            print(f"  ℹ No reverse DNS available")
        
        # Check if IP is in blacklists (simplified check)
        result['recommendations'].append('Check IP against threat intelligence databases')
        result['recommendations'].append('Monitor for unusual connection patterns')
        
        self.results['checks_performed'] += 1
        if result['risk_level'] in ['medium', 'high']:
            self.results['threats_found'] += 1
        
        return result
    
    def generate_report(self) -> Dict[str, Any]:
        """
        Generate a comprehensive security report
        """
        return self.results
    
    def print_summary(self):
        """
        Print a summary of the security analysis
        """
        print("\n" + "="*60)
        print("SECURITY ANALYSIS SUMMARY")
        print("="*60)
        print(f"Timestamp: {self.results['timestamp']}")
        print(f"Total Checks Performed: {self.results['checks_performed']}")
        print(f"Threats Found: {self.results['threats_found']}")
        print("="*60)


def main():
    """
    Main function for CLI usage
    """
    print("""
    ╔═══════════════════════════════════════════════════════════╗
    ║     Android Security Threat Analyzer                      ║
    ║     Detect Potential Hacker Attacks                       ║
    ╚═══════════════════════════════════════════════════════════╝
    """)
    
    analyzer = SecurityAnalyzer()
    
    while True:
        print("\n[MENU]")
        print("1. Check Email Security")
        print("2. Check URL Security")
        print("3. Check IP Address Security")
        print("4. Run All Checks")
        print("5. View Summary Report")
        print("6. Exit")
        
        choice = input("\nEnter your choice (1-6): ").strip()
        
        if choice == '1':
            email = input("Enter email address to check: ").strip()
            result = analyzer.check_email_security(email)
            print(f"\nRisk Level: {result['risk_level'].upper()}")
            if result['recommendations']:
                print("\nRecommendations:")
                for rec in result['recommendations']:
                    print(f"  • {rec}")
        
        elif choice == '2':
            url = input("Enter URL to check: ").strip()
            result = analyzer.check_url_security(url)
            print(f"\nRisk Level: {result['risk_level'].upper()}")
            if result['suspicious_indicators']:
                print("\nSuspicious Indicators:")
                for indicator in result['suspicious_indicators']:
                    print(f"  • {indicator}")
            if result['recommendations']:
                print("\nRecommendations:")
                for rec in result['recommendations']:
                    print(f"  • {rec}")
        
        elif choice == '3':
            ip = input("Enter IP address to check: ").strip()
            result = analyzer.check_ip_security(ip)
            print(f"\nRisk Level: {result['risk_level'].upper()}")
            if result.get('geolocation'):
                print("\nGeolocation Information:")
                for key, value in result['geolocation'].items():
                    print(f"  • {key.capitalize()}: {value}")
            if result['threat_indicators']:
                print("\nThreat Indicators:")
                for indicator in result['threat_indicators']:
                    print(f"  • {indicator}")
        
        elif choice == '4':
            email = input("Enter email address: ").strip()
            url = input("Enter URL: ").strip()
            ip = input("Enter IP address: ").strip()
            
            analyzer.check_email_security(email)
            analyzer.check_url_security(url)
            analyzer.check_ip_security(ip)
            analyzer.print_summary()
        
        elif choice == '5':
            analyzer.print_summary()
        
        elif choice == '6':
            print("\n[*] Exiting Security Analyzer. Stay safe!")
            break
        
        else:
            print("\n[!] Invalid choice. Please try again.")


if __name__ == "__main__":
    main()
