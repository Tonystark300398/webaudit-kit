import requests
import time

def check_status(url):
    """
    Kiểm tra trạng thái website
    Returns:
        dict: {
            "url": url thực tế (sau redirect),
            "online": True/False,
            "http_code": status code (200, 301, 404, etc.),
            "response_time_ms": thời gian phản hồi
        }
    """
    
    result = {
        "url": url,  # Tạm thời, sẽ cập nhật sau
        "online": False,
        "http_code": None,
        "response_time_ms": None,
    }

    try:
        start = time.time()
        # QUAN TRỌNG: Thêm allow_redirects=True để theo dõi redirect
        r = requests.get(url, timeout=10, allow_redirects=True)
        end = time.time()

        # CẬP NHẬT URL THỰC TẾ SAU REDIRECT
        result["url"] = r.url
        
        result["online"] = True
        result["http_code"] = r.status_code
        result["response_time_ms"] = round((end - start) * 1000, 2)

    except requests.exceptions.Timeout:
        # Timeout - server không phản hồi kịp
        result["online"] = False
        result["http_code"] = 0
        
    except requests.exceptions.ConnectionError:
        # Không thể kết nối đến server
        result["online"] = False
        result["http_code"] = 0
        
    except requests.exceptions.RequestException as e:
        # Các lỗi khác
        result["online"] = False
        result["http_code"] = 0

    return result