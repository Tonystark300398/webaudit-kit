import requests
import time

def check_status(url):

    result = {
        "url": url,
        "online": False,
        "http_code": None,
        "response_time_ms": None,
    }

    try:
        start = time.time()
        r = requests.get(url, timeout=5)
        end = time.time()

        result["online"] = True
        result["http_code"] = r.status_code
        result["response_time_ms"] = round((end - start) * 1000, 2)

    except requests.exceptions.RequestException:
        result["online"] = False

    return result
url = "https://google.com"
res = check_status(url)
print(res)
