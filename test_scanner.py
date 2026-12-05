
from scanner import analyze_url

test_urls = [
    "https://www.google.com",
    "http://192.168.1.10/login",
    "http://secure-login-verify-account.example.com",
    "https://bit.ly/example",
]

for url in test_urls:
    print("\nTesting:", url)

    try:
        result = analyze_url(url)

        print("Risk Score:", result["risk_score"])
        print("Risk Level:", result["risk_level"])

        for finding in result["findings"]:
            print("-", finding["indicator"])

    except ValueError as error:
        print("Error:", error)
