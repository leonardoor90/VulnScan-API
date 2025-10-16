import aiohttp
import ssl
import asyncio
import socket
from typing import Dict, List, Optional
from datetime import datetime
import urllib.parse

class SecurityScanner:
    def __init__(self):
        self.session = None
    
    async def __aenter__(self):
        timeout = aiohttp.ClientTimeout(total=30)
        self.session = aiohttp.ClientSession(timeout=timeout)
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self.session:
            await self.session.close()
    
    async def scan_website(self, url: str) -> Dict:
        """Executa análise completa de segurança"""
        results = {
            "score": 100,  # Começa com 100 e reduz por cada problema
            "vulnerabilities": {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0
            },
            "vulnerabilities_list": [],
            "security_headers": []
        }
        
        try:
            # Análise de headers de segurança
            headers_analysis = await self.analyze_security_headers(url)
            results["security_headers"] = headers_analysis["headers"]
            results["score"] -= headers_analysis["score_penalty"]
            
            # Adicionar vulnerabilidades baseadas nos headers ausentes
            for header in headers_analysis["headers"]:
                if header["status"] == "missing":
                    severity = "high" if header["importance"] == "high" else "medium"
                    results["vulnerabilities"][severity] += 1
                    results["vulnerabilities_list"].append({
                        "type": f"Missing {header['name']} Header",
                        "severity": severity,
                        "description": header["description"],
                        "recommendation": header["recommendation"],
                        "cvss_score": 7.0 if severity == "high" else 5.0
                    })
                elif header["status"] == "weak":
                    results["vulnerabilities"]["medium"] += 1
                    results["vulnerabilities_list"].append({
                        "type": f"Weak {header['name']} Configuration",
                        "severity": "medium",
                        "description": f"O header {header['name']} está presente mas com configuração fraca: {header['value']}",
                        "recommendation": header["recommendation"],
                        "cvss_score": 4.0
                    })
            
            # Análise SSL (se HTTPS)
            if url.startswith('https://'):
                ssl_analysis = await self.analyze_ssl(url)
                results["score"] -= ssl_analysis["score_penalty"]
                results["vulnerabilities_list"].extend(ssl_analysis["vulnerabilities"])
                
                # Contar vulnerabilidades SSL
                for vuln in ssl_analysis["vulnerabilities"]:
                    results["vulnerabilities"][vuln["severity"]] += 1
            
            # Garantir que o score não fique negativo
            results["score"] = max(0, results["score"])
            
        except Exception as e:
            print(f"Error during security scan: {e}")
            results["error"] = str(e)
            results["score"] = 0
        
        return results
    
    async def analyze_security_headers(self, url: str) -> Dict:
        """Analisa headers de segurança HTTP"""
        headers_info = [
            {
                "name": "Content-Security-Policy",
                "description": "Protege contra ataques XSS controlando quais recursos podem ser carregados.",
                "recommendation": "Adicione: Content-Security-Policy: default-src 'self'",
                "importance": "high"
            },
            {
                "name": "Strict-Transport-Security",
                "description": "Força o navegador a usar HTTPS, prevenindo ataques de downgrade.",
                "recommendation": "Adicione: Strict-Transport-Security: max-age=31536000; includeSubDomains",
                "importance": "high"
            },
            {
                "name": "X-Frame-Options",
                "description": "Previne ataques de clickjacking controlando como o site pode ser embutido em frames.",
                "recommendation": "Adicione: X-Frame-Options: DENY ou SAMEORIGIN",
                "importance": "medium"
            },
            {
                "name": "X-Content-Type-Options",
                "description": "Previne o navegador de detectar MIME types incorretamente (MIME sniffing).",
                "recommendation": "Adicione: X-Content-Type-Options: nosniff",
                "importance": "medium"
            },
            {
                "name": "Referrer-Policy",
                "description": "Controla quanto informação do referrer é incluída em requisições.",
                "recommendation": "Use: Referrer-Policy: strict-origin-when-cross-origin",
                "importance": "low"
            },
            {
                "name": "Permissions-Policy",
                "description": "Controla quais features e APIs do navegador podem ser usadas no site.",
                "recommendation": "Adicione uma política de permissões restritiva",
                "importance": "medium"
            }
        ]
        
        actual_headers = {}
        score_penalty = 0
        
        try:
            print(f"🔍 Fetching headers from: {url}")
            async with self.session.get(url, ssl=False, allow_redirects=True) as response:
                actual_headers = {k.lower(): v for k, v in response.headers.items()}
                print(f"📨 Headers recebidos: {list(actual_headers.keys())}")
                
        except Exception as e:
            print(f"❌ Error fetching headers from {url}: {e}")
            # Se não conseguiu acessar, considerar todos os headers como missing
            for header_info in headers_info:
                header_info["value"] = None
                header_info["status"] = "missing"
                if header_info["importance"] == "high":
                    score_penalty += 15
                elif header_info["importance"] == "medium":
                    score_penalty += 10
                else:
                    score_penalty += 5
            return {"headers": headers_info, "score_penalty": score_penalty}
        
        # Analisar cada header
        for header_info in headers_info:
            header_name_lower = header_info["name"].lower()
            
            if header_name_lower in actual_headers:
                header_info["value"] = actual_headers[header_name_lower]
                header_info["status"] = "present"
                print(f"✅ Header {header_info['name']} encontrado: {header_info['value'][:50]}...")
                # Verificar se a configuração é forte
                if self._is_weak_header_config(header_info["name"], header_info["value"]):
                    header_info["status"] = "weak"
                    score_penalty += 5
                    print(f"⚠️  Header {header_info['name']} com configuração fraca")
            else:
                header_info["value"] = None
                header_info["status"] = "missing"
                print(f"❌ Header {header_info['name']} ausente")
                if header_info["importance"] == "high":
                    score_penalty += 15
                elif header_info["importance"] == "medium":
                    score_penalty += 10
                else:
                    score_penalty += 5
        
        print(f"📊 Score penalty calculado: {score_penalty}")
        return {"headers": headers_info, "score_penalty": score_penalty}
    
    def _is_weak_header_config(self, header_name: str, header_value: str) -> bool:
        """Verifica se a configuração do header é fraca"""
        if not header_value:
            return False
            
        header_name_lower = header_name.lower()
        
        if header_name_lower == "content-security-policy":
            return "unsafe-inline" in header_value or "unsafe-eval" in header_value
            
        elif header_name_lower == "strict-transport-security":
            return "max-age=0" in header_value or "max-age=1" in header_value
            
        elif header_name_lower == "x-frame-options":
            return header_value.upper() not in ["DENY", "SAMEORIGIN"]
            
        elif header_name_lower == "referrer-policy":
            weak_policies = ["no-referrer-when-downgrade", "unsafe-url"]
            return header_value in weak_policies
            
        return False
    
    async def analyze_ssl(self, url: str) -> Dict:
        """Analisa certificado SSL (implementação básica)"""
        vulnerabilities = []
        score_penalty = 0
        
        try:
            parsed_url = urllib.parse.urlparse(url)
            hostname = parsed_url.hostname
            
            # Verificação básica de SSL
            context = ssl.create_default_context()
            with socket.create_connection((hostname, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    
                    # Verificar validade do certificado
                    not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                    if datetime.now() > not_after:
                        vulnerabilities.append({
                            "type": "SSL Certificate Expired",
                            "severity": "high",
                            "description": "O certificado SSL está expirado.",
                            "recommendation": "Renove o certificado SSL.",
                            "cvss_score": 7.5
                        })
                        score_penalty += 20
                        
        except ssl.SSLError as e:
            vulnerabilities.append({
                "type": "SSL Configuration Error",
                "severity": "high",
                "description": f"Problema na configuração SSL: {str(e)}",
                "recommendation": "Verifique a configuração SSL/TLS do servidor.",
                "cvss_score": 7.0
            })
            score_penalty += 25
        except Exception as e:
            # Ignorar outros erros para não afetar a análise principal
            print(f"SSL analysis error for {url}: {e}")
        
        return {"vulnerabilities": vulnerabilities, "score_penalty": score_penalty}