# main.py
import time  
import requests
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

def normalize_url(domain):
    """Phiên bản đơn giản - ưu tiên URL có thể truy cập được"""
    domain = domain.strip().lower()
    
    # Xử lý các định dạng đầu vào
    tests = []
    
    if domain.startswith(("http://", "https://")):
        tests.append(domain)  # Giữ nguyên
        # Thêm / nếu cần
        if not domain.endswith("/"):
            tests.append(domain + "/")
    else:
        # Thử cả với và không có www
        variations = [domain]
        if not domain.startswith("www."):
            variations.append("www." + domain)
        
        for var in variations:
            tests.append(f"http://{var}")
            tests.append(f"http://{var}/")
            tests.append(f"https://{var}")
            tests.append(f"https://{var}/")
    
    # Thử từng URL
    for test_url in tests:
        try:
            response = requests.get(
                test_url,
                timeout=8,
                allow_redirects=True,
                headers={
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
                }
            )
            # Chấp nhận mọi status code (kể cả 404, 403)
            # Quan trọng là có kết nối được
            return response.url
        except requests.exceptions.SSLError:
            # SSL error -> thử chuyển sang HTTP
            if test_url.startswith("https://"):
                http_url = test_url.replace("https://", "http://", 1)
                try:
                    response = requests.get(http_url, timeout=8, allow_redirects=True)
                    return response.url
                except:
                    continue
        except (requests.RequestException, ConnectionError):
            continue
    
    return None
def explain_security_header(header_name):
    explanations = {
        "Strict-Transport-Security":
        "Không có HSTS → Trình duyệt không ép dùng HTTPS, dễ bị nghe lén khi bị chuyển về HTTP.",

        "X-Frame-Options":
        "Không có X-Frame-Options → Website có thể bị nhúng vào trang giả mạo để lừa người dùng bấm nhầm (clickjacking).",

        "X-Content-Type-Options":
        "Không có X-Content-Type-Options → Trình duyệt có thể hiểu sai loại file, tăng nguy cơ chạy mã độc.",

        "Content-Security-Policy":
        "Không có CSP → Website dễ bị chèn mã độc (XSS) từ script bên ngoài.",
    }

    return explanations.get(header_name, "Không có giải thích cho header này.")

def explain_directory_listing():
    return (
        "Directory Listing đang bật → Hacker có thể xem cấu trúc thư mục, file nhạy cảm, file backup."
        " Điều này dẫn đến nguy cơ rò rỉ mã nguồn hoặc thông tin quan trọng."
    )
def explain_server_version(server):
    return (
        f"Server để lộ phiên bản ({server}) → Hacker có thể tìm CVE đúng phiên bản để khai thác."
        " Nên ẩn version hoặc dùng server_tokens off."
    )
def security_summary(url, headers, dirs, server):
    warnings = []

    # Thêm kiểm tra HTTPS
    if not check_https(url):
        warnings.append("❌ Không dùng HTTPS — Dữ liệu truyền đi không được mã hóa.")
    
    # Kiểm tra headers tồn tại trước
    if headers is None:
        warnings.append("❌ Không thể kiểm tra security headers.")
    else:
        for key, value in headers.items():
            if value is None:
                warnings.append(f"❌ Thiếu Header bảo mật: {key}")
    
    # Directory listing
    if dirs:
        warnings.append("⚠️ Directory Listing đang bật — Lộ cấu trúc thư mục và file nhạy cảm.")
    
    # Server version exposure
    if server:
        warnings.append(f"⚠️ Lộ phiên bản máy chủ ({server}) — Dễ bị dò CVE đúng phiên bản.")
    
    if not warnings:
        return "🔐 Không phát hiện rủi ro nghiêm trọng."
    
    return "\n".join(warnings)
def calculate_security_score(url, headers, dirs, server, https_check):
    """
    Tính điểm bảo mật từ 0-100%
    Returns: (score, total_points, achieved_points, details)
    """
    score_details = []
    total_points = 0
    achieved_points = 0
    
    # 1. HTTPS (30 điểm)
    total_points += 30
    if https_check:
        achieved_points += 30
        score_details.append("✅ HTTPS: 30/30 điểm")
    else:
        score_details.append("❌ HTTPS: 0/30 điểm")
    
    # 2. Security Headers (40 điểm - 10 điểm/header)
    total_points += 40
    header_points = 0
    if headers:
        important_headers = ["Strict-Transport-Security", "X-Frame-Options", 
                           "X-Content-Type-Options", "Content-Security-Policy"]
        
        for header in important_headers:
            if headers.get(header):
                header_points += 10
    
    achieved_points += header_points
    score_details.append(f"🛡️ Security Headers: {header_points}/40 điểm")
    
    # 3. No Directory Listing (15 điểm)
    total_points += 15
    if not dirs:
        achieved_points += 15
        score_details.append("✅ No Directory Listing: 15/15 điểm")
    else:
        score_details.append("❌ Directory Listing: 0/15 điểm")
    
    # 4. Server Version Hidden (15 điểm)
    total_points += 15
    if not server or server == "" or server.lower() in ["none", "undefined", "unknown"]:
        achieved_points += 15
        score_details.append("✅ Server Hidden: 15/15 điểm")
    else:
        # Giảm điểm nếu lộ version chi tiết
        if '/' in server:  # Có version như Apache/2.4.29
            achieved_points += 5
            score_details.append("⚠️ Server Partial: 5/15 điểm")
        else:
            achieved_points += 10  # Chỉ lộ tên server
            score_details.append("⚠️ Server Name Only: 10/15 điểm")
    
    # Tính tỉ lệ %
    if total_points > 0:
        score_percent = round((achieved_points / total_points) * 100, 1)
    else:
        score_percent = 0
    
    return score_percent, total_points, achieved_points, score_details
def get_security_benchmark(score):
    """So sánh điểm với các mức chuẩn"""
    benchmarks = {
        "🟢 RẤT TỐT": 90,
        "🟡 KHÁ": 70,
        "🟠 TRUNG BÌNH": 50,
        "🔴 YẾU": 30,
        "⚫ RẤT YẾU": 0
    }

    for level, min_score in benchmarks.items():
        if score >= min_score:
            return level
    
    return "⚫ RẤT YẾU"

def compare_with_popular_sites(score):
    """So sánh với các website phổ biến (dữ liệu mẫu)"""
    popular_sites_scores = {
        "https://github.com": 95,
        "https://facebook.com": 85,
        "https://google.com": 80,  # Google không dùng một số headers truyền thống
        "https://microsoft.com": 88,
        "https://apple.com": 92,
        "Website trung bình": 65,
        "Website yếu (HTTP only)": 30
    }
    
    comparisons = []
    for site, site_score in popular_sites_scores.items():
        diff = score - site_score
        if diff > 10:
            comparisons.append(f"✓ Tốt hơn {site}")
        elif diff > 0:
            comparisons.append(f"≈ Tương đương {site}")
        elif diff > -10:
            comparisons.append(f"≈ Kém hơn {site} một chút")
        else:
            comparisons.append(f"✗ Kém hơn {site} nhiều")
    
    return comparisons[:3]  # Chỉ lấy 3 so sánh đầu
def print_box(title, content, width=60, auto_adjust=True):
    """
    In nội dung trong box đẹp mắt
    
    Args:
        title: Tiêu đề box
        content: Nội dung (string hoặc list)
        width: Chiều rộng box (mặc định 60)
        auto_adjust: Tự động điều chỉnh width theo nội dung nếu True
    """
    
    # Xác định width cuối cùng
    final_width = width
    
    if auto_adjust:
        # Tìm độ dài lớn nhất
        max_len = len(str(title))
        
        if isinstance(content, list):
            for item in content:
                max_len = max(max_len, len(str(item)))
        else:
            for line in str(content).split('\n'):
                max_len = max(max_len, len(line))
        
        # Tính width mới
        calculated_width = max_len + 8  # +8 cho padding
        # Giới hạn trong khoảng hợp lý
        calculated_width = max(50, min(calculated_width, 120))
        
        # Chọn width lớn hơn giữa tính toán và tham số
        final_width = max(final_width, calculated_width)
    
    # Đảm bảo width tối thiểu
    final_width = max(final_width, len(title) + 8)
    
    # In box
    print("\n" + "╔" + "═" * (final_width-2) + "╗")
    print(f"║ {title:^{final_width-4}} ║")
    print("╠" + "═" * (final_width-2) + "╣")
    
    # Hàm xử lý từng dòng
    def process_line(line_text):
        line_str = str(line_text)
        
        # Nếu dòng quá dài, cắt thành nhiều dòng
        if len(line_str) > final_width - 4:
            parts = []
            # Cắt tại khoảng trắng nếu có thể
            if ' ' in line_str:
                words = line_str.split()
                current_part = ""
                
                for word in words:
                    if len(current_part) + len(word) + 1 <= final_width - 4:
                        current_part += (" " if current_part else "") + word
                    else:
                        if current_part:
                            parts.append(current_part)
                        current_part = word
                
                if current_part:
                    parts.append(current_part)
            else:
                # Không có khoảng trắng, cắt đơn giản
                parts = [line_str[i:i+final_width-4] for i in range(0, len(line_str), final_width-4)]
            
            return parts
        else:
            return [line_str]
    
    # Xử lý nội dung
    if isinstance(content, list):
        for line in content:
            for part in process_line(line):
                print(f"║ {part:<{final_width-4}} ║")
    else:
        lines = str(content).split('\n')
        for line in lines:
            for part in process_line(line):
                print(f"║ {part:<{final_width-4}} ║")
    
    print("╚" + "═" * (final_width-2) + "╝")

def print_progress_bar(percentage, length=30):
    """In thanh tiến trình"""
    filled = int(length * percentage / 100)
    bar = "█" * filled + "░" * (length - filled)
    return f"[{bar}] {percentage}%"
def main():
    domain = input("Nhập domain (ví dụ: google.com): ").strip()
    url = normalize_url(domain)

    if url is None:
        print("❌ Không truy cập được website bằng cả HTTPS và HTTP.")
        return
    
    print(f"\n{'🔍' * 10} ĐANG KIỂM TRA {url} {'🔍' * 10}\n")
    result = check_status(url)

    print("\n" + "="*50)
    print("📊 KẾT QUẢ KIỂM TRA WEBSITE")
    print("="*50)
    print(f"🌐 URL: {result['url']}")
    print(f"📡 Online: {'✅ CÓ' if result['online'] else '❌ KHÔNG'}")
    print(f"🔢 HTTP Code: {result['http_code']}")
    print(f"💬 Giải thích: {explain_status_code(result['http_code'])}")
    print(f"⏱️ Response Time: {result['response_time_ms']} ms")
    print("="*50)

    print("📊 KẾT QUẢ KIỂM TRA BẢO MẬT")
    print("="*50)
    https_check = check_https(url)
    headers = check_headers(url)
    dirs = check_directory_listing(url)
    server = check_server_version(url)

     # Tính điểm bảo mật
    score, total_pts, achieved_pts, score_details = calculate_security_score(
        url, headers, dirs, server, https_check
    )
    # Hiển thị thanh tiến trình
    print(f"\n📈 ĐIỂM BẢO MẬT: {print_progress_bar(score)}")
    print(f"   Đạt được: {achieved_pts}/{total_pts} điểm")
    print(f"   Xếp hạng: {get_security_benchmark(score)}\n")
     # ========== PHẦN 3: CHI TIẾT BẢO MẬT ==========
    print_box("🛡️ CHI TIẾT KIỂM TRA BẢO MẬT", [
        f"🔒 HTTPS: {'✅ CÓ' if https_check else '❌ KHÔNG'}",
        f"🖥️ Server: {server if server else 'Không xác định'}",
        f"📂 Directory Listing: {'❌ CÓ' if dirs else '✅ KHÔNG'}"
    ], 60)
    # Hiển thị headers
    print("\n📋 SECURITY HEADERS:")
    if headers:
        headers_display = []
        for key, value in headers.items():
            if value:
                headers_display.append(f"  ✅ {key}: {value[:50]}...")
            else:
                headers_display.append(f"  ❌ {key}: Thiếu")
                headers_display.append(f"     ⚠️ {explain_security_header(key)}")
        for line in headers_display:
            print(line)
    else:
        print("  ❌ Không lấy được headers")
     # ========== PHẦN 4: SO SÁNH & ĐỀ XUẤT ==========
    print_box("📊 SO SÁNH & ĐÁNH GIÁ", [
        f"Điểm bảo mật của bạn: {score}%",
        f"Mức độ: {get_security_benchmark(score)}",
        "",
        "So sánh với các website:"
    ] + compare_with_popular_sites(score)[:3], 60)

     # ========== PHẦN 5: ĐỀ XUẤT CẢI THIỆN ==========
    recommendations = []
    
    if not https_check:
        recommendations.append("🔸 Thiết lập HTTPS (SSL Certificate)")
    
    if headers:
        missing = [h for h, v in headers.items() if not v]
        for header in missing:
            if header == "Strict-Transport-Security":
                recommendations.append(f"🔸 Thêm header: {header} (bảo vệ chuyển hướng HTTPS)")
            elif header == "Content-Security-Policy":
                recommendations.append(f"🔸 Thêm header: {header} (chống XSS)")
            else:
                recommendations.append(f"🔸 Thêm header: {header}")
    if dirs:
        recommendations.append("🔸 Tắt Directory Listing trong server config")
    if server and '/' in server:
        recommendations.append("🔸 Ẩn server version trong cấu hình")
    
    if recommendations:
        print_box("💡 ĐỀ XUẤT CẢI THIỆN", recommendations, 60)
    else:
        print_box("🎉 CHÚC MỪNG", [
            "Website của bạn có bảo mật tốt!",
            "Tiếp tục duy trì và cập nhật thường xuyên."
        ], 60)
    # ========== PHẦN 6: TỔNG HỢP ==========
    warnings = security_summary(url, headers, dirs, server)
    print_box("⚠️ TỔNG HỢP CẢNH BÁO", warnings.split('\n') if warnings else ["Không có cảnh báo nghiêm trọng"], 60)
    
    # Footer
    print(f"\n{'🔐' * 10} KIỂM TRA HOÀN TẤT {'🔐' * 10}")
    print(f"Thời gian: {time.strftime('%H:%M:%S %d/%m/%Y')}")


if __name__ == "__main__":
    main()
