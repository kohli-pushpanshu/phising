"""
PhishShield Testing Framework
Comprehensive testing for phishing detection accuracy and performance
"""

import asyncio
import json
import time
import statistics
from typing import List, Dict, Any, Tuple
import aiohttp
from datetime import datetime

class PhishShieldTester:
    """Comprehensive testing framework for PhishShield"""
    
    def __init__(self, backend_url: str = "http://localhost:8000"):
        self.backend_url = backend_url
        self.test_results = []
        
        # Test datasets
        self.phishing_urls = [
            "http://paypal-verification.suspicious-domain.com/login",
            "https://amazon-security.fake-domain.tk/account",
            "http://microsoft-support.scam-site.ml/verify",
            "https://apple-id.verification-required.ga/secure",
            "http://bank-security-alert.malicious.cf/update",
            "https://facebook-security.phishing-site.ru/login",
            "http://192.168.1.100/paypal/login.php",
            "https://bit.ly/fake-amazon-deal",
            "http://googIe.com/accounts/recovery", # Homoglyph attack
            "https://secure-banking-update.now.tk/verify"
        ]
        
        self.legitimate_urls = [
            "https://www.paypal.com",
            "https://www.amazon.com",
            "https://www.microsoft.com",
            "https://www.apple.com",
            "https://www.google.com",
            "https://www.facebook.com",
            "https://www.github.com",
            "https://www.stackoverflow.com",
            "https://www.wikipedia.org",
            "https://www.reddit.com"
        ]
        
        self.phishing_emails = [
            {
                "content": """
                URGENT: Your PayPal account has been limited!
                
                Dear Customer,
                
                We have temporarily limited your PayPal account due to suspicious activity. 
                To restore your account, you must verify your information immediately.
                
                Click here to verify: http://paypal-verification.suspicious-domain.com
                
                You have 24 hours to complete this process or your account will be permanently suspended.
                
                Best regards,
                PayPal Security Team
                """,
                "source_type": "email",
                "expected": "likely_phishing"
            },
            {
                "content": """
                Congratulations! You've won $1,000,000!
                
                Click here immediately to claim your prize:
                http://winner-lottery.scam-site.tk
                
                This offer expires in 24 hours!
                """,
                "source_type": "email",
                "expected": "likely_phishing"
            },
            {
                "content": """
                Hi there,
                
                Your Amazon order #123456789 has been shipped and will arrive tomorrow.
                
                Track your package: https://www.amazon.com/tracking
                
                Thanks for shopping with us!
                Amazon Team
                """,
                "source_type": "email",
                "expected": "safe"
            }
        ]
    
    async def test_url_analysis(self, url: str, expected_threat: str = None) -> Dict[str, Any]:
        """Test URL analysis endpoint"""
        start_time = time.time()
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    f"{self.backend_url}/analyze/comprehensive",
                    json={
                        "url": url,
                        "text_content": "",
                        "source_type": "web"
                    },
                    timeout=aiohttp.ClientTimeout(total=30)
                ) as response:
                    if response.status == 200:
                        result = await response.json()
                        analysis_time = time.time() - start_time
                        
                        return {
                            "url": url,
                            "expected": expected_threat,
                            "actual": result.get("threat_level", "unknown"),
                            "risk_score": result.get("risk_score", 0),
                            "confidence": result.get("confidence", 0),
                            "analysis_time": analysis_time,
                            "success": True,
                            "error": None
                        }
                    else:
                        return {
                            "url": url,
                            "expected": expected_threat,
                            "success": False,
                            "error": f"HTTP {response.status}",
                            "analysis_time": time.time() - start_time
                        }
                        
        except Exception as e:
            return {
                "url": url,
                "expected": expected_threat,
                "success": False,
                "error": str(e),
                "analysis_time": time.time() - start_time
            }
    
    async def test_email_analysis(self, email_data: Dict[str, Any]) -> Dict[str, Any]:
        """Test email content analysis"""
        start_time = time.time()
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    f"{self.backend_url}/analyze/comprehensive",
                    json={
                        "url": "",
                        "text_content": email_data["content"],
                        "source_type": email_data["source_type"]
                    },
                    timeout=aiohttp.ClientTimeout(total=30)
                ) as response:
                    if response.status == 200:
                        result = await response.json()
                        analysis_time = time.time() - start_time
                        
                        return {
                            "content_preview": email_data["content"][:100] + "...",
                            "expected": email_data["expected"],
                            "actual": result.get("threat_level", "unknown"),
                            "risk_score": result.get("risk_score", 0),
                            "confidence": result.get("confidence", 0),
                            "analysis_time": analysis_time,
                            "success": True,
                            "error": None
                        }
                    else:
                        return {
                            "content_preview": email_data["content"][:100] + "...",
                            "expected": email_data["expected"],
                            "success": False,
                            "error": f"HTTP {response.status}",
                            "analysis_time": time.time() - start_time
                        }
                        
        except Exception as e:
            return {
                "content_preview": email_data["content"][:100] + "...",
                "expected": email_data["expected"],
                "success": False,
                "error": str(e),
                "analysis_time": time.time() - start_time
            }
    
    async def run_performance_test(self, num_requests: int = 10) -> Dict[str, Any]:
        """Test system performance with concurrent requests"""
        print(f"Running performance test with {num_requests} concurrent requests...")
        
        # Use a mix of URLs for realistic testing
        test_urls = (self.phishing_urls + self.legitimate_urls)[:num_requests]
        
        start_time = time.time()
        
        # Run concurrent requests
        tasks = [self.test_url_analysis(url) for url in test_urls]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        total_time = time.time() - start_time
        
        # Calculate performance metrics
        successful_requests = [r for r in results if not isinstance(r, Exception) and r.get("success")]
        failed_requests = [r for r in results if isinstance(r, Exception) or not r.get("success")]
        
        analysis_times = [r["analysis_time"] for r in successful_requests if "analysis_time" in r]
        
        return {
            "total_requests": num_requests,
            "successful_requests": len(successful_requests),
            "failed_requests": len(failed_requests),
            "total_time": total_time,
            "requests_per_second": num_requests / total_time if total_time > 0 else 0,
            "avg_analysis_time": statistics.mean(analysis_times) if analysis_times else 0,
            "median_analysis_time": statistics.median(analysis_times) if analysis_times else 0,
            "max_analysis_time": max(analysis_times) if analysis_times else 0,
            "min_analysis_time": min(analysis_times) if analysis_times else 0
        }
    
    async def run_accuracy_test(self) -> Dict[str, Any]:
        """Test detection accuracy on known datasets"""
        print("Running accuracy test...")
        
        all_results = []
        
        # Test phishing URLs
        print("Testing phishing URLs...")
        for url in self.phishing_urls:
            result = await self.test_url_analysis(url, "likely_phishing")
            all_results.append(result)
            if result["success"]:
                print(f"  {url}: {result['actual']} (score: {result['risk_score']:.2f})")
        
        # Test legitimate URLs
        print("Testing legitimate URLs...")
        for url in self.legitimate_urls:
            result = await self.test_url_analysis(url, "safe")
            all_results.append(result)
            if result["success"]:
                print(f"  {url}: {result['actual']} (score: {result['risk_score']:.2f})")
        
        # Test phishing emails
        print("Testing phishing emails...")
        for email_data in self.phishing_emails:
            result = await self.test_email_analysis(email_data)
            all_results.append(result)
            if result["success"]:
                print(f"  Email: {result['actual']} (score: {result['risk_score']:.2f})")
        
        # Calculate accuracy metrics
        successful_tests = [r for r in all_results if r["success"]]
        
        if not successful_tests:
            return {"error": "No successful tests to calculate accuracy"}
        
        # Calculate confusion matrix
        true_positives = 0  # Correctly identified phishing
        true_negatives = 0  # Correctly identified safe
        false_positives = 0  # Incorrectly flagged as phishing
        false_negatives = 0  # Missed phishing
        
        for result in successful_tests:
            expected = result.get("expected")
            actual = result.get("actual")
            
            if not expected:
                continue
                
            if expected in ["likely_phishing", "confirmed_phishing"]:
                if actual in ["likely_phishing", "confirmed_phishing", "suspicious"]:
                    true_positives += 1
                else:
                    false_negatives += 1
            elif expected == "safe":
                if actual == "safe":
                    true_negatives += 1
                else:
                    false_positives += 1
        
        total_with_expected = true_positives + true_negatives + false_positives + false_negatives
        
        if total_with_expected == 0:
            return {"error": "No tests with expected results"}
        
        accuracy = (true_positives + true_negatives) / total_with_expected
        precision = true_positives / (true_positives + false_positives) if (true_positives + false_positives) > 0 else 0
        recall = true_positives / (true_positives + false_negatives) if (true_positives + false_negatives) > 0 else 0
        f1_score = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
        
        return {
            "total_tests": len(successful_tests),
            "tests_with_expected": total_with_expected,
            "true_positives": true_positives,
            "true_negatives": true_negatives,
            "false_positives": false_positives,
            "false_negatives": false_negatives,
            "accuracy": accuracy,
            "precision": precision,
            "recall": recall,
            "f1_score": f1_score,
            "false_positive_rate": false_positives / (false_positives + true_negatives) if (false_positives + true_negatives) > 0 else 0
        }
    
    async def test_backend_health(self) -> Dict[str, Any]:
        """Test backend health and availability"""
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(f"{self.backend_url}/health", timeout=aiohttp.ClientTimeout(total=10)) as response:
                    if response.status == 200:
                        health_data = await response.json()
                        return {
                            "status": "healthy",
                            "services": health_data.get("services", {}),
                            "response_time": response.headers.get("X-Response-Time", "unknown")
                        }
                    else:
                        return {
                            "status": "unhealthy",
                            "error": f"HTTP {response.status}"
                        }
        except Exception as e:
            return {
                "status": "unreachable",
                "error": str(e)
            }
    
    async def run_comprehensive_test(self) -> Dict[str, Any]:
        """Run all tests and generate comprehensive report"""
        print("=" * 60)
        print("PhishShield Comprehensive Testing Report")
        print("=" * 60)
        print(f"Started at: {datetime.now()}")
        print(f"Backend URL: {self.backend_url}")
        print()
        
        # Test backend health
        print("1. Testing Backend Health...")
        health_result = await self.test_backend_health()
        print(f"   Status: {health_result['status']}")
        if health_result['status'] == 'healthy':
            services = health_result.get('services', {})
            for service, ready in services.items():
                print(f"   {service}: {'✓' if ready else '✗'}")
        print()
        
        # Test accuracy
        print("2. Testing Detection Accuracy...")
        accuracy_result = await self.run_accuracy_test()
        if "error" not in accuracy_result:
            print(f"   Accuracy: {accuracy_result['accuracy']:.2%}")
            print(f"   Precision: {accuracy_result['precision']:.2%}")
            print(f"   Recall: {accuracy_result['recall']:.2%}")
            print(f"   F1 Score: {accuracy_result['f1_score']:.2%}")
            print(f"   False Positive Rate: {accuracy_result['false_positive_rate']:.2%}")
        else:
            print(f"   Error: {accuracy_result['error']}")
        print()
        
        # Test performance
        print("3. Testing Performance...")
        performance_result = await self.run_performance_test(20)
        print(f"   Requests/Second: {performance_result['requests_per_second']:.2f}")
        print(f"   Avg Analysis Time: {performance_result['avg_analysis_time']:.2f}s")
        print(f"   Success Rate: {performance_result['successful_requests']}/{performance_result['total_requests']}")
        print()
        
        # Generate overall assessment
        print("4. Overall Assessment:")
        
        # Check if system meets requirements
        requirements_met = []
        
        if health_result['status'] == 'healthy':
            requirements_met.append("✓ Backend is healthy and responsive")
        else:
            requirements_met.append("✗ Backend health issues detected")
        
        if "error" not in accuracy_result:
            if accuracy_result['accuracy'] >= 0.95:
                requirements_met.append("✓ Accuracy requirement met (≥95%)")
            else:
                requirements_met.append(f"✗ Accuracy below requirement ({accuracy_result['accuracy']:.1%} < 95%)")
            
            if accuracy_result['false_positive_rate'] <= 0.02:
                requirements_met.append("✓ False positive rate acceptable (≤2%)")
            else:
                requirements_met.append(f"✗ False positive rate too high ({accuracy_result['false_positive_rate']:.1%} > 2%)")
        
        if performance_result['avg_analysis_time'] <= 0.1:
            requirements_met.append("✓ Response time requirement met (≤100ms)")
        else:
            requirements_met.append(f"✗ Response time above requirement ({performance_result['avg_analysis_time']:.0f}ms > 100ms)")
        
        for req in requirements_met:
            print(f"   {req}")
        
        print("\n" + "=" * 60)
        
        return {
            "timestamp": datetime.now().isoformat(),
            "backend_url": self.backend_url,
            "health": health_result,
            "accuracy": accuracy_result,
            "performance": performance_result,
            "requirements_met": [req.startswith("✓") for req in requirements_met]
        }

async def main():
    """Run the comprehensive test suite"""
    tester = PhishShieldTester()
    result = await tester.run_comprehensive_test()
    
    # Save results to file
    with open(f"test_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json", "w") as f:
        json.dump(result, f, indent=2, default=str)
    
    print("Test results saved to file.")

if __name__ == "__main__":
    asyncio.run(main())