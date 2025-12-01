# main.py
from Status_checker.status import check_status
from Security.security import check_https, check_headers, check_directory_listing, check_server_version

def explain_status_code(code):
    """Giải thích ý nghĩa mã HTTP status"""
    status_explanations = {
        200: "✅ THÀNH CÔNG - Website hoạt động tốt",
        301: "🔄 CHUYỂN HƯỚNG - Website đã chuyển sang URL khác",
        302: "🔄 CHUYỂN HƯỚNG TẠM THỜI",
        400: "❌ LỖI YÊU CẦU - Request không hợp lệ",
        401: "❌ CHƯA XÁC THỰC - Cần đăng nhập",
        403: "❌ BỊ CẤM - Không có quyền truy cập",
        404: "❌ KHÔNG TÌM THẤY - Trang không tồn tại",
        500: "🔥 LỖI SERVER - Máy chủ gặp sự cố",
        502: "🔥 LỖI GATEWAY - Gateway không phản hồi",
        503: "🔥 DỊCH VỤ KHÔNG KHẢ DỤNG - Server quá tải",
        504: "🔥 GATEWAY TIMEOUT - Gateway hết thời gian chờ"
    }
    return status_explanations.get(code, f"❓ MÃ LẠ: {code}")

def main():
    # Nhập domain từ người dùng
    domain = input("Nhập domain (ví dụ: google.com): ").strip()

    # Thêm https:// nếu cần
    if not domain.startswith(("http://", "https://")):
        url = "https://" + domain
    else:
        url = domain

    # Check status
    print(f"🔍 Đang kiểm tra: {url}")
    result = check_status(url)

    # Hiển thị kết quả chi tiết
    print("\n" + "="*50)
    print("📊 KẾT QUẢ KIỂM TRA WEBSITE")
    print("="*50)
    print(f"🌐 URL: {result['url']}")
    print(f"📡 Online: {'✅ CÓ' if result['online'] else '❌ KHÔNG'}")
    print(f"🔢 HTTP Code: {result['http_code']}")
    print(f"💬 Giải thích: {explain_status_code(result['http_code'])}")
    print(f"⏱️ Response Time: {result['response_time_ms']} ms")
    print("="*50)
    #check security
    print("\n" + "="*50)
    print("📊 KẾT QUẢ KIỂM TRA BẢO MẬT")
    print("="*50)
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    print("🔒 Kiểm tra HTTPS:", "✅ Có" if check_https(url) else "❌ Không")
    print("🛡️ Kiểm tra Header:")
    headers = check_headers(url)
    if headers:
        for key, value in headers.items():
            print(f"  {key}: {value}")
    else:
            print("  Không lấy được header")

    dirs = check_directory_listing(url)
    print("📂 Directory lộ:", dirs if dirs else "Không phát hiện")

    server = check_server_version(url)
    print("🖥️ Server Version:", server)
    print("="*50)

if __name__ == "__main__":
    main()
