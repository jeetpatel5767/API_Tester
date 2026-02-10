"""
Security API Integration Tool
Queries multiple security APIs to get comprehensive information about IPs, domains, URLs, and file hashes.

APIs integrated:
1. VirusTotal - Malware analysis and threat intelligence
2. IPInfo - IP geolocation and network information
3. AbuseIPDB - IP abuse and blacklist checking
4. CriminalIP - Asset search and threat intelligence
5. Censys - Internet-wide scanning and search
"""

import os
import json
import requests
from dotenv import load_dotenv
from typing import Dict, Any, Optional

# Load environment variables from .env file
load_dotenv()

# API Keys from environment variables
VIRUSTOTAL_API_KEY = os.getenv('VIRUSTOTAL_API_KEY')
IPINFO_API_KEY = os.getenv('IPINFO_API_KEY')
ABUSEIPDB_API_KEY = os.getenv('ABUSEIPDB_API_KEY')
CRIMINALIP_API_KEY = os.getenv('CRIMINALIP_API_KEY')
CENSYS_API_ID = os.getenv('CENSYS_API_ID')
CENSYS_API_SECRET = os.getenv('CENSYS_API_SECRET')


class SecurityAPIClient:
    """Main client for all security API integrations"""
    
    def __init__(self):
        self.virustotal_key = VIRUSTOTAL_API_KEY
        self.ipinfo_key = IPINFO_API_KEY
        self.abuseipdb_key = ABUSEIPDB_API_KEY
        self.criminalip_key = CRIMINALIP_API_KEY
        self.censys_id = CENSYS_API_ID
        self.censys_secret = CENSYS_API_SECRET
        
    def test_api_connectivity(self) -> Dict[str, str]:
        """Test connectivity for all configured APIs"""
        results = {}
        
        # Test VirusTotal
        if not self.virustotal_key:
            results['VirusTotal'] = '❌ Key Missing'
        else:
            try:
                # Small probe call
                url = "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8"
                resp = requests.get(url, headers={"x-apikey": self.virustotal_key}, timeout=5)
                results['VirusTotal'] = '✅ OK' if resp.status_code == 200 else f'❌ Error ({resp.status_code})'
            except: results['VirusTotal'] = '❌ Connection Failed'

        # Test IPInfo
        if not self.ipinfo_key:
            results['IPInfo'] = '❌ Key Missing'
        else:
            try:
                url = f"https://ipinfo.io/8.8.8.8?token={self.ipinfo_key}"
                resp = requests.get(url, timeout=5)
                results['IPInfo'] = '✅ OK' if resp.status_code == 200 else f'❌ Error ({resp.status_code})'
            except: results['IPInfo'] = '❌ Connection Failed'

        # Test AbuseIPDB
        if not self.abuseipdb_key:
            results['AbuseIPDB'] = '❌ Key Missing'
        else:
            try:
                url = "https://api.abuseipdb.com/api/v2/check"
                headers = {"Key": self.abuseipdb_key, "Accept": "application/json"}
                resp = requests.get(url, headers=headers, params={"ipAddress": "8.8.8.8"}, timeout=5)
                results['AbuseIPDB'] = '✅ OK' if resp.status_code == 200 else f'❌ Error ({resp.status_code})'
            except: results['AbuseIPDB'] = '❌ Connection Failed'

        # Test CriminalIP
        if not self.criminalip_key:
            results['CriminalIP'] = '❌ Key Missing'
        else:
            try:
                url = "https://api.criminalip.io/v1/asset/ip/report/summary?ip=8.8.8.8"
                headers = {"x-api-key": self.criminalip_key}
                resp = requests.get(url, headers=headers, timeout=5)
                results['CriminalIP'] = '✅ OK' if resp.status_code == 200 else f'❌ Error ({resp.status_code})'
            except: results['CriminalIP'] = '❌ Connection Failed'

        # Test Censys
        if not self.censys_id or not self.censys_secret:
            results['Censys'] = '❌ Credentials Missing'
        else:
            try:
                url = "https://search.censys.io/api/v2/hosts/8.8.8.8"
                resp = requests.get(url, auth=(self.censys_id, self.censys_secret), timeout=5)
                results['Censys'] = '✅ OK' if resp.status_code == 200 else f'❌ Error ({resp.status_code})'
            except: results['Censys'] = '❌ Connection Failed'
            
        return results

    
    # ==================== VIRUSTOTAL API ====================
    def check_virustotal_ip(self, ip_address: str) -> Optional[Dict[str, Any]]:
        """
        Get comprehensive IP information from VirusTotal
        Maximum fields extracted: whois, country, network, reputation, detections, etc.
        """
        if not self.virustotal_key:
            print("⚠️  VirusTotal API key not found")
            return None
            
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip_address}"
        headers = {"x-apikey": self.virustotal_key}
        
        try:
            response = requests.get(url, headers=headers)
            response.raise_for_status()
            data = response.json()
            
            # Extract maximum fields
            attributes = data.get('data', {}).get('attributes', {})
            
            result = {
                'ip': ip_address,
                'country': attributes.get('country'),
                'continent': attributes.get('continent'),
                'network': attributes.get('network'),
                'asn': attributes.get('asn'),
                'as_owner': attributes.get('as_owner'),
                'regional_internet_registry': attributes.get('regional_internet_registry'),
                'whois': attributes.get('whois'),
                'whois_date': attributes.get('whois_date'),
                'reputation': attributes.get('reputation'),
                'last_analysis_stats': attributes.get('last_analysis_stats'),
                'last_analysis_date': attributes.get('last_analysis_date'),
                'last_modification_date': attributes.get('last_modification_date'),
                'total_votes': attributes.get('total_votes'),
                'tags': attributes.get('tags'),
                'jarm': attributes.get('jarm'),
            }
            
            print(f"✅ VirusTotal IP data retrieved for {ip_address}")
            return result
            
        except requests.exceptions.RequestException as e:
            print(f"❌ VirusTotal API error: {e}")
            return None
    
    
    def check_virustotal_domain(self, domain: str) -> Optional[Dict[str, Any]]:
        """
        Get comprehensive domain information from VirusTotal
        Maximum fields: DNS records, whois, reputation, categories, etc.
        """
        if not self.virustotal_key:
            print("⚠️  VirusTotal API key not found")
            return None
            
        url = f"https://www.virustotal.com/api/v3/domains/{domain}"
        headers = {"x-apikey": self.virustotal_key}
        
        try:
            response = requests.get(url, headers=headers)
            response.raise_for_status()
            data = response.json()
            
            attributes = data.get('data', {}).get('attributes', {})
            
            result = {
                'domain': domain,
                'categories': attributes.get('categories'),
                'creation_date': attributes.get('creation_date'),
                'last_update_date': attributes.get('last_update_date'),
                'last_dns_records': attributes.get('last_dns_records'),
                'last_dns_records_date': attributes.get('last_dns_records_date'),
                'last_https_certificate': attributes.get('last_https_certificate'),
                'last_https_certificate_date': attributes.get('last_https_certificate_date'),
                'popularity_ranks': attributes.get('popularity_ranks'),
                'registrar': attributes.get('registrar'),
                'reputation': attributes.get('reputation'),
                'last_analysis_stats': attributes.get('last_analysis_stats'),
                'last_analysis_date': attributes.get('last_analysis_date'),
                'whois': attributes.get('whois'),
                'whois_date': attributes.get('whois_date'),
                'tags': attributes.get('tags'),
                'total_votes': attributes.get('total_votes'),
            }
            
            print(f"✅ VirusTotal domain data retrieved for {domain}")
            return result
            
        except requests.exceptions.RequestException as e:
            print(f"❌ VirusTotal API error: {e}")
            return None
    
    
    def check_virustotal_file_hash(self, file_hash: str) -> Optional[Dict[str, Any]]:
        """
        Get comprehensive file hash information from VirusTotal
        Maximum fields: detections, file info, behavior, signatures, etc.
        """
        if not self.virustotal_key:
            print("⚠️  VirusTotal API key not found")
            return None
            
        url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
        headers = {"x-apikey": self.virustotal_key}
        
        try:
            response = requests.get(url, headers=headers)
            response.raise_for_status()
            data = response.json()
            
            attributes = data.get('data', {}).get('attributes', {})
            
            result = {
                'hash': file_hash,
                'md5': attributes.get('md5'),
                'sha1': attributes.get('sha1'),
                'sha256': attributes.get('sha256'),
                'file_type': attributes.get('type_description'),
                'file_extension': attributes.get('type_extension'),
                'file_size': attributes.get('size'),
                'magic': attributes.get('magic'),
                'meaningful_name': attributes.get('meaningful_name'),
                'first_submission_date': attributes.get('first_submission_date'),
                'last_submission_date': attributes.get('last_submission_date'),
                'last_analysis_date': attributes.get('last_analysis_date'),
                'last_analysis_stats': attributes.get('last_analysis_stats'),
                'last_analysis_results': attributes.get('last_analysis_results'),
                'reputation': attributes.get('reputation'),
                'times_submitted': attributes.get('times_submitted'),
                'total_votes': attributes.get('total_votes'),
                'tags': attributes.get('tags'),
                'names': attributes.get('names'),
                'signature_info': attributes.get('signature_info'),
                'sandbox_verdicts': attributes.get('sandbox_verdicts'),
                'crowdsourced_ids_stats': attributes.get('crowdsourced_ids_stats'),
            }
            
            print(f"✅ VirusTotal file hash data retrieved for {file_hash}")
            return result
            
        except requests.exceptions.RequestException as e:
            print(f"❌ VirusTotal API error: {e}")
            return None
    
    
    # ==================== IPINFO API ====================
    def check_ipinfo(self, ip_address: str) -> Optional[Dict[str, Any]]:
        """
        Get comprehensive IP information from IPInfo
        Maximum fields: location, ASN, company, privacy detection, abuse contact, etc.
        """
        if not self.ipinfo_key:
            print("⚠️  IPInfo API key not found")
            return None
            
        url = f"https://ipinfo.io/{ip_address}?token={self.ipinfo_key}"
        
        try:
            response = requests.get(url)
            response.raise_for_status()
            data = response.json()
            
            result = {
                'ip': data.get('ip'),
                'hostname': data.get('hostname'),
                'city': data.get('city'),
                'region': data.get('region'),
                'country': data.get('country'),
                'loc': data.get('loc'),  # Latitude,Longitude
                'org': data.get('org'),  # ASN + Organization name
                'postal': data.get('postal'),
                'timezone': data.get('timezone'),
                'asn': data.get('asn', {}).get('asn') if isinstance(data.get('asn'), dict) else None,
                'asn_name': data.get('asn', {}).get('name') if isinstance(data.get('asn'), dict) else None,
                'asn_domain': data.get('asn', {}).get('domain') if isinstance(data.get('asn'), dict) else None,
                'asn_route': data.get('asn', {}).get('route') if isinstance(data.get('asn'), dict) else None,
                'asn_type': data.get('asn', {}).get('type') if isinstance(data.get('asn'), dict) else None,
                'company': data.get('company', {}).get('name') if isinstance(data.get('company'), dict) else None,
                'company_domain': data.get('company', {}).get('domain') if isinstance(data.get('company'), dict) else None,
                'company_type': data.get('company', {}).get('type') if isinstance(data.get('company'), dict) else None,
                'privacy': data.get('privacy'),  # VPN, proxy, tor, relay, hosting
                'abuse': data.get('abuse'),  # Abuse contact info
                'domains': data.get('domains'),  # Domains hosted on this IP
            }
            
            print(f"✅ IPInfo data retrieved for {ip_address}")
            return result
            
        except requests.exceptions.RequestException as e:
            print(f"❌ IPInfo API error: {e}")
            return None
    
    
    # ==================== ABUSEIPDB API ====================
    def check_abuseipdb(self, ip_address: str, max_age_days: int = 90) -> Optional[Dict[str, Any]]:
        """
        Get comprehensive IP abuse information from AbuseIPDB
        Maximum fields: abuse score, usage type, ISP, reports, categories, etc.
        
        Args:
            ip_address: IP to check
            max_age_days: Age in days to check reports (default 90, max 365)
        """
        if not self.abuseipdb_key:
            print("⚠️  AbuseIPDB API key not found")
            return None
            
        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {
            "Key": self.abuseipdb_key,
            "Accept": "application/json"
        }
        params = {
            "ipAddress": ip_address,
            "maxAgeInDays": max_age_days,
            "verbose": ""  # Get all available data
        }
        
        try:
            response = requests.get(url, headers=headers, params=params)
            response.raise_for_status()
            data = response.json()
            
            ip_data = data.get('data', {})
            
            result = {
                'ip': ip_data.get('ipAddress'),
                'is_public': ip_data.get('isPublic'),
                'ip_version': ip_data.get('ipVersion'),
                'is_whitelisted': ip_data.get('isWhitelisted'),
                'abuse_confidence_score': ip_data.get('abuseConfidenceScore'),
                'country_code': ip_data.get('countryCode'),
                'country_name': ip_data.get('countryName'),
                'usage_type': ip_data.get('usageType'),
                'isp': ip_data.get('isp'),
                'domain': ip_data.get('domain'),
                'hostnames': ip_data.get('hostnames'),
                'total_reports': ip_data.get('totalReports'),
                'num_distinct_users': ip_data.get('numDistinctUsers'),
                'last_reported_at': ip_data.get('lastReportedAt'),
                'reports': ip_data.get('reports'),  # Detailed list of abuse reports
            }
            
            print(f"✅ AbuseIPDB data retrieved for {ip_address}")
            return result
            
        except requests.exceptions.RequestException as e:
            print(f"❌ AbuseIPDB API error: {e}")
            return None
    
    
    # ==================== CRIMINALIP API ====================
    def check_criminalip(self, ip_address: str) -> Optional[Dict[str, Any]]:
        """Get IP information from CriminalIP"""
        if not self.criminalip_key:
            return None
            
        url = f"https://api.criminalip.io/v1/asset/ip/report/summary?ip={ip_address}"
        headers = {"x-api-key": self.criminalip_key}
        
        try:
            response = requests.get(url, headers=headers)
            response.raise_for_status()
            data = response.json()
            print(f"✅ CriminalIP data retrieved for {ip_address}")
            return data
        except Exception as e:
            print(f"❌ CriminalIP API error: {e}")
            return None

    # ==================== CENSYS API ====================
    def check_censys(self, ip_address: str) -> Optional[Dict[str, Any]]:
        """Get IP information from Censys"""
        if not self.censys_id or not self.censys_secret:
            return None
            
        url = f"https://search.censys.io/api/v2/hosts/{ip_address}"
        try:
            response = requests.get(url, auth=(self.censys_id, self.censys_secret))
            response.raise_for_status()
            data = response.json()
            print(f"✅ Censys data retrieved for {ip_address}")
            return data
        except Exception as e:
            print(f"❌ Censys API error: {e}")
            return None
    
    
    # ==================== COMBINED ANALYSIS ====================
    def analyze_ip(self, ip_address: str) -> Dict[str, Any]:
        """
        Run all IP-related APIs and combine results
        Returns maximum data from: VirusTotal, IPInfo, AbuseIPDB
        """
        print(f"\n{'='*60}")
        print(f"🔍 Analyzing IP Address: {ip_address}")
        print(f"{'='*60}\n")
        
        results = {
            'ip': ip_address,
            'virustotal': self.check_virustotal_ip(ip_address),
            'ipinfo': self.check_ipinfo(ip_address),
            'abuseipdb': self.check_abuseipdb(ip_address),
        }
        
        print(f"\n{'='*60}")
        print(f"✨ IP Analysis Complete")
        print(f"{'='*60}\n")
        
        return results
    
    
    def analyze_domain(self, domain: str) -> Dict[str, Any]:
        """
        Run domain analysis using VirusTotal
        Returns maximum domain data
        """
        print(f"\n{'='*60}")
        print(f"🔍 Analyzing Domain: {domain}")
        print(f"{'='*60}\n")
        
        results = {
            'domain': domain,
            'virustotal': self.check_virustotal_domain(domain),
        }
        
        print(f"\n{'='*60}")
        print(f"✨ Domain Analysis Complete")
        print(f"{'='*60}\n")
        
        return results
    
    
    def analyze_file_hash(self, file_hash: str) -> Dict[str, Any]:
        """
        Run file hash-related APIs
        """
        print(f"\n{'='*60}")
        print(f"🔍 Analyzing File Hash: {file_hash}")
        print(f"{'='*60}\n")
        
        results = {
            'hash': file_hash,
            'virustotal': self.check_virustotal_file_hash(file_hash),
        }
        
        print(f"\n{'='*60}")
        print(f"✨ File Hash Analysis Complete")
        print(f"{'='*60}\n")
        
        return results


# ==================== MAIN EXECUTION ====================
def main():
    """Main execution function - Interactive IP Analysis"""
    
    print("\n" + "="*60)
    print("🛡️  SECURITY API INTEGRATION TOOL")
    print("="*60)
    
    # Initialize the client
    client = SecurityAPIClient()
    
    # Check if API keys are working
    print("\n📋 Testing API Connectivity...")
    api_status = client.test_api_connectivity()
    
    for api_name, status in api_status.items():
        print(f"  {status} {api_name}")
    
    print("\n" + "="*60)
    
    # Get IP address from user
    ip_address = input("\n🔍 Enter IP address to analyze: ").strip()
    
    if not ip_address:
        print("❌ No IP address provided. Exiting.\n")
        return
    
    print("\n" + "="*60)
    print(f"Analyzing IP: {ip_address}")
    print("="*60 + "\n")
    
    # ============ VIRUSTOTAL ============
    print("="*60)
    print("📊 VIRUSTOTAL")
    print("="*60)
    vt_result = client.check_virustotal_ip(ip_address)
    if vt_result:
        print(f"  Country: {vt_result.get('country', 'N/A')}")
        print(f"  Network: {vt_result.get('network', 'N/A')}")
        print(f"  ASN: {vt_result.get('asn', 'N/A')}")
        print(f"  AS Owner: {vt_result.get('as_owner', 'N/A')}")
        print(f"  Reputation: {vt_result.get('reputation', 'N/A')}")
        stats = vt_result.get('last_analysis_stats', {})
        if stats:
            print(f"  Analysis Stats:")
            print(f"    - Malicious: {stats.get('malicious', 0)}")
            print(f"    - Suspicious: {stats.get('suspicious', 0)}")
            print(f"    - Harmless: {stats.get('harmless', 0)}")
            print(f"    - Undetected: {stats.get('undetected', 0)}")
    else:
        print("  ❌ No data available")
    
    # ============ IPINFO ============
    print("\n" + "="*60)
    print("📊 IPINFO")
    print("="*60)
    ipinfo_result = client.check_ipinfo(ip_address)
    if ipinfo_result:
        print(f"  IP: {ipinfo_result.get('ip', 'N/A')}")
        print(f"  Hostname: {ipinfo_result.get('hostname', 'N/A')}")
        print(f"  City: {ipinfo_result.get('city', 'N/A')}")
        print(f"  Region: {ipinfo_result.get('region', 'N/A')}")
        print(f"  Country: {ipinfo_result.get('country', 'N/A')}")
        print(f"  Location: {ipinfo_result.get('loc', 'N/A')}")
        print(f"  Organization: {ipinfo_result.get('org', 'N/A')}")
        print(f"  Timezone: {ipinfo_result.get('timezone', 'N/A')}")
        if ipinfo_result.get('privacy'):
            print(f"  Privacy Flags: {ipinfo_result.get('privacy')}")
    else:
        print("  ❌ No data available")
    
    # ============ ABUSEIPDB ============
    print("\n" + "="*60)
    print("📊 ABUSEIPDB")
    print("="*60)
    abuseipdb_result = client.check_abuseipdb(ip_address)
    if abuseipdb_result:
        print(f"  IP: {abuseipdb_result.get('ip', 'N/A')}")
        print(f"  Country: {abuseipdb_result.get('country_name', 'N/A')} ({abuseipdb_result.get('country_code', 'N/A')})")
        print(f"  ISP: {abuseipdb_result.get('isp', 'N/A')}")
        print(f"  Domain: {abuseipdb_result.get('domain', 'N/A')}")
        print(f"  Usage Type: {abuseipdb_result.get('usage_type', 'N/A')}")
        print(f"  ⚠️  Abuse Confidence Score: {abuseipdb_result.get('abuse_confidence_score', 'N/A')}%")
        print(f"  Total Reports: {abuseipdb_result.get('total_reports', 0)}")
        print(f"  Distinct Reporters: {abuseipdb_result.get('num_distinct_users', 0)}")
        print(f"  Whitelisted: {abuseipdb_result.get('is_whitelisted', False)}")
        print(f"  Last Reported: {abuseipdb_result.get('last_reported_at', 'N/A')}")
        
        # Show summary of reports if available
        reports = abuseipdb_result.get('reports', [])
        if reports and len(reports) > 0:
            print(f"\n  📝 Recent Reports Summary (showing first 3 of {len(reports)}):")
            for i, report in enumerate(reports[:3], 1):
                print(f"    Report #{i}:")
                print(f"      Date: {report.get('reportedAt', 'N/A')}")
                print(f"      Reporter: {report.get('reporterCountryName', 'N/A')}")
                categories = report.get('categories', [])
                print(f"      Categories: {', '.join(map(str, categories)) if categories else 'N/A'}")
                comment = report.get('comment', '')
                if comment:
                    # Truncate long comments
                    short_comment = comment[:100] + "..." if len(comment) > 100 else comment
                    print(f"      Comment: {short_comment}")
    else:
        print("  ❌ No data available")

    # ============ CRIMINALIP ============
    print("\n" + "="*60)
    print("📊 CRIMINALIP")
    print("="*60)
    cip_result = client.check_criminalip(ip_address)
    if cip_result:
        # Extract summary info
        score = cip_result.get('score', {})
        print(f"  Inbound Score: {score.get('inbound', 'N/A')}")
        print(f"  Outbound Score: {score.get('outbound', 'N/A')}")
        
        issues = cip_result.get('issue', {})
        if issues:
            print(f"  Detected Issues: {', '.join([k for k, v in issues.items() if v]) if any(issues.values()) else 'None'}")
            
        tags = cip_result.get('tag', [])
        if tags:
            print(f"  Tags: {', '.join(tags)}")
            
        whois = cip_result.get('whois', {})
        if whois:
            print(f"  Registrar: {whois.get('registrar', 'N/A')}")
            print(f"  Org: {whois.get('org', 'N/A')}")
    else:
        print("  ❌ No data available")

    # ============ CENSYS ============
    print("\n" + "="*60)
    print("📊 CENSYS")
    print("="*60)
    censys_result = client.check_censys(ip_address)
    if censys_result:
        # Extract key host info
        services = censys_result.get('result', {}).get('services', [])
        print(f"  Total Services/Ports Found: {len(services)}")
        if services:
            ports = [str(s.get('port')) for s in services]
            print(f"  Open Ports: {', '.join(ports[:10])}{'...' if len(ports) > 10 else ''}")
        
        location = censys_result.get('result', {}).get('location', {})
        if location:
            print(f"  City: {location.get('city', 'N/A')}")
            print(f"  Continent: {location.get('continent', 'N/A')}")
            
        autonomous_system = censys_result.get('result', {}).get('autonomous_system', {})
        if autonomous_system:
            print(f"  ASN: {autonomous_system.get('asn', 'N/A')}")
            print(f"  Name: {autonomous_system.get('name', 'N/A')}")
    else:
        print("  ❌ No data available")
    
    print("\n" + "="*60)
    print("✅ Analysis Complete!")
    print("="*60 + "\n")


if __name__ == "__main__":
    main()
