import os
import sys
import json
import time
import datetime
from PyQt5.QtWidgets import QMessageBox, QFileDialog
from PyQt5.QtGui import QTextDocument, QTextCursor
from PyQt5.QtPrintSupport import QPrinter
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.pdfbase.ttfonts import TTFont

# THÊM DÒNG NÀY để hỗ trợ Unicode
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.cidfonts import UnicodeCIDFont

# Đăng ký font Unicode
try:
    pdfmetrics.registerFont(UnicodeCIDFont('STSong-Light'))
    font_name = 'STSong-Light'  # Font hỗ trợ Unicode
except:
    pass  # Nếu không được thì dùng font đã đăng ký


class ReportExporter:
    """Class xử lý xuất báo cáo ra các định dạng khác nhau"""
    
    def __init__(self, scan_results, parent_window=None):
        """
        Khởi tạo ReportExporter
        
        Args:
            scan_results (dict): Kết quả scan
            parent_window: Cửa sổ cha (để hiển thị QMessageBox)
        """
        self.scan_results = scan_results
        self.parent_window = parent_window
    
    def export_report(self, file_path, file_type):
        """
        Xuất báo cáo theo định dạng
        
        Args:
            file_path (str): Đường dẫn file
            file_type (str): Loại file ('pdf', 'html', 'json', 'txt')
        
        Returns:
            bool: True nếu thành công, False nếu thất bại
        """
        try:
            if file_type == 'pdf':
                return self.export_pdf(file_path)
            elif file_type == 'html':
                return self.export_html(file_path)
            elif file_type == 'json':
                return self.export_json(file_path)
            elif file_type == 'txt':
                return self.export_text(file_path)
            else:
                if self.parent_window:
                    QMessageBox.warning(self.parent_window, "Lỗi", f"Định dạng {file_type} không được hỗ trợ!")
                return False
        except Exception as e:
            if self.parent_window:
                QMessageBox.critical(self.parent_window, "Lỗi", f"Xuất báo cáo thất bại:\n{str(e)}")
            return False
    
    def export_pdf(self, file_path):
        """Xuất báo cáo PDF"""
        try:
            # Import reportlab
            from reportlab.lib.pagesizes import A4
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib.units import inch
            from reportlab.lib import colors
            from reportlab.lib.enums import TA_CENTER, TA_LEFT
            from reportlab.pdfbase import pdfmetrics
            from reportlab.pdfbase.ttfonts import TTFont
            
            # Đăng ký font tiếng Việt
            font_name = self._register_vietnamese_font()
            
            # Tạo document
            doc = SimpleDocTemplate(file_path, pagesize=A4)
            story = []
            
            # Định nghĩa styles
            styles = getSampleStyleSheet()
            
            title_style = ParagraphStyle(
                'CustomTitle',
                parent=styles['Heading1'],
                fontName=font_name,
                fontSize=22,
                textColor=colors.HexColor('#4CAF50'),
                spaceAfter=25,
                alignment=TA_CENTER
            )
            
            heading_style = ParagraphStyle(
                'CustomHeading',
                parent=styles['Heading2'],
                fontName=font_name,
                fontSize=14,
                textColor=colors.HexColor('#2196F3'),
                spaceAfter=10,
                spaceBefore=15
            )
            
            normal_style = ParagraphStyle(
                'CustomNormal',
                parent=styles['Normal'],
                fontName=font_name,
                fontSize=10,
                textColor=colors.black,
                spaceAfter=5
            )
            
            # 1. Tiêu đề
            title = Paragraph("<b>BÁO CÁO BẢO MẬT WEBSITE</b>", title_style)
            story.append(title)
            
            # 2. Thông tin cơ bản
            story.append(Paragraph(f"<b>Thời gian:</b> {time.strftime('%H:%M:%S %d/%m/%Y')}", normal_style))
            story.append(Paragraph(f"<b>URL:</b> {self.scan_results.get('url', 'N/A')}", normal_style))
            story.append(Spacer(1, 15))
            
            # 3. Tình trạng bảo mật website
            story.append(Paragraph("<b>1.TÌNH TRẠNG BẢO MẬT WEBSITE</b>", heading_style))
            
            # Tính điểm và trạng thái
            score = self.scan_results.get('score', 0)
            score_status = self._get_score_status(score)
            
            # Tạo table tổng quan
            overview_data = [# Header với giải thích ngắn
            ['CHỈ SỐ KIỂM TRA', 'KẾT QUẢ', 'Ý NGHĨA / ĐÁNH GIÁ'],
            
            # 1. Điểm tổng quan - quan trọng nhất
            ['ĐIỂM BẢO MẬT TỔNG THỂ',
            f"{score}/100 điểm",
            f"Mức độ an toàn: {score_status}"],
            
            # 2. HTTPS - tách rõ trạng thái và ý nghĩa
            ['MÃ HÓA KẾT NỐI (HTTPS)',
            'CÓ SSL/TLS' if self.scan_results.get('https') else 'CHƯA CÓ SSL/TLS',
            'Dữ liệu được mã hóa' if self.scan_results.get('https') 
            else 'Dữ liệu truyền dạng rõ, dễ bị đánh cắp'],
            
            # 3. HTTP Status - giải thích rõ hơn
            ['MÃ PHẢN HỒI MÁY CHỦ',
            f"HTTP {self.scan_results.get('http_code', '---')}",
            f"{self._get_http_status(self.scan_results.get('http_code', 0))}"],
            
            # 4. Tốc độ - thêm ngưỡng so sánh
            ['TỐC ĐỘ PHẢN HỒI',
            f"{self.scan_results.get('response_time', 0)} ms",
            'Nhanh (< 1000ms)' if self.scan_results.get('response_time', 1000) < 1000 
            else 'Cần cải thiện (≥ 1000ms)'],
            
            # 5. Trạng thái truy cập
            ['TRẠNG THÁI TRUY CẬP',
            'TRUY CẬP ĐƯỢC' if self.scan_results.get('online') else 'KHÔNG TRUY CẬP ĐƯỢC',
            'Website đang hoạt động bình thường' if self.scan_results.get('online')
            else 'Website không phản hồi hoặc bị lỗi']
        ]
            # Tạo table tổng quan - Phiên bản chuyên nghiệp
            overview_table = Table(overview_data, colWidths=[2.2*inch, 2.6*inch])

            overview_table.setStyle(TableStyle([
                # Header row - màu xanh đậm
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#2E7D32')),  # Xanh đậm chuyên nghiệp
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                ('ALIGN', (0, 0), (-1, 0), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), font_name),
                ('FONTSIZE', (0, 0), (-1, 0), 11),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 10),
                ('FONTWEIGHT', (0, 0), (-1, 0), 'BOLD'),
                
                # Data rows
                ('BACKGROUND', (0, 1), (-1, -1), colors.white),
                ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#E0E0E0')),  # Xám nhẹ
                ('FONTSIZE', (0, 1), (-1, -1), 10),  # Tăng lên 10 cho dễ đọc
                ('FONTNAME', (0, 1), (-1, -1), font_name),
                ('ALIGN', (0, 1), (0, -1), 'LEFT'),   # Cột 1 căn trái
                ('ALIGN', (1, 1), (1, -1), 'LEFT'),   # Cột 2 căn trái
                ('LEFTPADDING', (0, 0), (-1, -1), 8),  # Thêm padding
                ('RIGHTPADDING', (0, 0), (-1, -1), 8),
                ('TOPPADDING', (0, 0), (-1, -1), 6),
                ('BOTTOMPADDING', (0, 1), (-1, -1), 6),
                
                # Row background alternating
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), 
                [colors.white, colors.HexColor('#F9F9F9')]),
            ]))
            
            story.append(overview_table)
            story.append(Spacer(1, 15))
            # 4. Security Headers
            story.append(Paragraph("<b>2.CÀI ĐẶT BẢO MẬT WEBSITE</b>", heading_style))
            description = Paragraph("<i>Các thiết lập này giúp bảo vệ website khỏi nhiều loại tấn công phổ biến</i>",ParagraphStyle(
                    'Description',
                    parent=normal_style,
                    fontName=font_name,
                    fontSize=12,
                    textColor=colors.black,
                    spaceAfter=10
                )
            )
            story.append(description)
            
            headers = self.scan_results.get('headers', {})
            if headers:
                headers_data = [['Thiết lập', 'Tình trạng', 'Mức độ quan trọng']]
                important_headers = {
                    "Strict-Transport-Security": "Bảo vệ chuyển hướng HTTPS",
                    "Frame-Options": "Chống clickjacking",
                    "Content-Type-Options": "Chống MIME sniffing", 
                    "Content-Security-Policy": "Chống tấn công XSS"
                }
                for header, description_vn in important_headers.items():
                    value = headers.get(header)
                    has_header = bool(value)
                    status = "Đã cài đặt" if has_header else "Chưa cài đặt"
                    priority = "Cao" if not has_header else "Đã an toàn"
                if has_header and value:
                    display_info = f"{description_vn} (Đã cấu hình)"
                else:
                    display_info = description_vn
                        
                headers_data.append([display_info, status, priority])
                
               
                headers_table = Table(headers_data, colWidths=[2.5*inch, 1.8*inch, 1.5*inch])
                headers_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#21B1F3")),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                    ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                    ('ALIGN', (1, 1), (2, -1), 'CENTER'),
                    ('FONTNAME', (0, 0), (-1, 0), font_name),
                    ('FONTSIZE', (0, 0), (-1, 0), 10),
                    ('BOTTOMPADDING', (0, 0), (-1, 0), 8),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.white),
                    ('GRID', (0, 0), (-1, -1), 1, colors.lightgrey),
                    ('FONTSIZE', (0, 1), (-1, -1), 9),
                    ('FONTNAME', (0, 1), (-1, -1), font_name),
                    ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f9f9f9')]),
                ]))
                story.append(headers_table)
                # Thêm chú thích đơn giản
                story.append(Spacer(1, 10))
                note_style = ParagraphStyle(
                    'NoteStyle',
                    parent=normal_style,
                    fontName=font_name,
                    fontSize=10,
                    textColor=colors.grey,
                    spaceAfter=5
                )
                story.append(Paragraph("<b>THÔNG TIN CHI TIẾT CHO KỸ THUẬT</b>", 
                    ParagraphStyle(
                        'TechHeading',
                        parent=heading_style,
                        fontName=font_name,
                        fontSize=11,
                        textColor=colors.HexColor("#FF9822"),
                        spaceAfter=5
                    )
                ))
                tech_note = Paragraph(
                    "<i>Dưới đây là thông tin kỹ thuật chi tiết để hỗ trợ việc khắc phục:</i>",
                    note_style
                )
                story.append(tech_note)
                
                # Tạo bảng chi tiết kỹ thuật
                tech_data = [['Header', 'Giá trị hiện tại', 'Khuyến nghị']]
                
                for header in important_headers.keys():
                    value = headers.get(header)
                    current_value = value[:60] + "..." if value and len(value) > 60 else (value or "Không có")
                    # Khuyến nghị tương ứng
                    recommendations = {
                        "Strict-Transport-Security": "Strict-Transport-Security: max-age=31536000",
                        "Frame-Options": "X-Frame-Options: DENY",
                        "Content-Type-Options": "X-Content-Type-Options: nosniff",
                        "Content-Security-Policy": "Content-Security-Policy: default-src 'self'"
                    }
                    tech_data.append([header, current_value, recommendations.get(header, "")])
                tech_table = Table(tech_data, colWidths=[2.5*inch, 1.5*inch, 2.5*inch])
                tech_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#FF9800')),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                    ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                    ('FONTNAME', (0, 0), (-1, 0), font_name),
                    ('FONTSIZE', (0, 0), (-1, 0), 9),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#FFF3E0')),
                    ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#FFCC80')),
                    ('FONTSIZE', (0, 1), (-1, -1), 8),
                    ('FONTNAME', (0, 1), (-1, -1), font_name),
                ]))
                story.append(tech_table)
            else:
                story.append(Paragraph("Không thể kiểm tra thông tin bảo mật headers", normal_style))

            story.append(Spacer(1, 15))
            
            # 5. Cảnh báo bảo mật
            story.append(Paragraph("<b>3.CÁC VẤN ĐỀ BẢO MẬT CẦN SỬA</b>", heading_style))
            
            warnings = self.scan_results.get('warnings', [])
            if warnings:
                for warning in warnings:
                    warning_text = f"{warning}"
                    warning_para = Paragraph(warning_text, ParagraphStyle(
                        'Warning',
                        parent=normal_style,
                        fontName=font_name,
                        textColor=colors.red,
                        leftIndent=15
                    ))
                    story.append(warning_para)
            else:
                story.append(Paragraph("Không phát hiện rủi ro nghiêm trọng.", normal_style))
            
            story.append(Spacer(1, 15))
            
            # 6. Đề xuất cải thiện
            story.append(Paragraph("<b>4.CÁC VẤN ĐỀ CẦN KHẮC PHỤC NGAY</b>", heading_style))
            description = Paragraph("<i>Các điểm yếu này cần được sửa chữa sớm để đảm bảo an toàn cho website và dữ liệu khách hàng</i>", 
                ParagraphStyle(
                    'Description',
                    parent=normal_style,
                    fontName=font_name,
                    fontSize=12,
                    textColor=colors.black,
                    spaceAfter=10
                )
            )
            story.append(description)
            if warnings:
                # Phân loại cảnh báo theo mức độ nghiêm trọng
                high_priority = []
                medium_priority = []
                
                for warning in warnings:
                    warning_lower = warning.lower()
                    # Phân loại dựa trên từ khóa
                    if any(keyword in warning_lower for keyword in ['https', 'ssl', 'tls', 'mã hóa', 'đánh cắp', 'lộ dữ liệu']):
                        high_priority.append(("Cao", warning))
                    elif any(keyword in warning_lower for keyword in ['directory', 'thư mục', 'phiên bản', 'server', 'cve']):
                        high_priority.append(("Cao", warning))
                    elif any(keyword in warning_lower for keyword in ['header', 'frame', 'content', 'policy']):
                        medium_priority.append(("Trung bình", warning))
                    else:
                        medium_priority.append(("Trung bình", warning))
            all_warnings = high_priority + medium_priority
            # Tạo bảng đơn giản nhưng chi tiết
            if all_warnings:
                warnings_data = [['Mức độ', 'Vấn đề bảo mật', 'Khuyến nghị']]
                
                # Xử lý từng loại cảnh báo
                for priority, warning in all_warnings:
                    if 'Strict-Transport-Security' in warning:
                        issue = "Thiếu HSTS header"
                        solution = "Thêm Strict-Transport-Security"
                    elif 'Frame-Options' in warning:
                        issue = "Thiếu X-Frame-Options"
                        solution = "Thêm X-Frame-Options: DENY"
                    elif 'Content-Type-Options' in warning:
                        issue = "Thiếu X-Content-Type-Options"
                        solution = "Thêm X-Content-Type-Options: nosniff"
                    elif 'Content-Security-Policy' in warning:
                        issue = "Thiếu CSP header"
                        solution = "Thêm Content-Security-Policy"
                    elif 'HTTPS' in warning:
                        issue = "Chưa có HTTPS"
                        solution = "Cài đặt SSL Certificate"
                    elif 'Directory' in warning:
                        issue = "Directory listing đang bật"
                        solution = "Tắt trong cấu hình server"
                    elif 'phiên bản' in warning or 'server' in warning.lower():
                        issue = "Lộ phiên bản server"
                        solution = "Ẩn trong cấu hình"
                    else:
                        issue = warning
                        solution = "Kiểm tra và sửa"
                    # Chỉ thêm vào bảng nếu chưa có issue tương tự
                    if not any(issue in row[1] for row in warnings_data[1:]):
                        warnings_data.append([priority, issue, solution])
                
                warnings_table = Table(warnings_data, colWidths=[1.2*inch, 2.8*inch, 2.5*inch])
                warnings_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#D32F2F')),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                    ('ALIGN', (0, 0), (-1, 0), 'CENTER'),
                    ('ALIGN', (0, 1), (0, -1), 'CENTER'),
                    ('ALIGN', (1, 1), (2, -1), 'LEFT'),
                    ('FONTNAME', (0, 0), (-1, 0), font_name),
                    ('FONTSIZE', (0, 0), (-1, 0), 10),
                    ('BOTTOMPADDING', (0, 0), (-1, 0), 8),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.white),
                    ('GRID', (0, 0), (-1, -1), 1, colors.lightgrey),
                    ('FONTSIZE', (0, 1), (-1, -1), 9),
                    ('FONTNAME', (0, 1), (-1, -1), font_name),
                    ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f9f9f9')]),
                ]))
                story.append(warnings_table)
                if high_priority:
                    urgent_note = Paragraph(
                        f"<b>Ưu tiên cao:</b> Có {len(high_priority)} vấn đề cần khắc phục <b>ngay trong tuần này</b>",
                        ParagraphStyle(
                            'UrgentNote',
                            parent=normal_style,
                            fontName=font_name,
                            fontSize=11,
                            textColor=colors.red,
                            spaceAfter=5
                        )
                    )
                    story.append(urgent_note)
                # THÊM PHẦN: Hướng dẫn kỹ thuật chi tiết
                story.append(Paragraph("<b>HƯỚNG DẪN KỸ THUẬT CHI TIẾT</b>", 
                    ParagraphStyle(
                        'TechGuideHeading',
                        parent=heading_style,
                        fontName=font_name,
                        fontSize=11,
                        textColor=colors.HexColor('#388E3C'),
                        spaceAfter=5
                    )
                ))
                tech_guide_note = Paragraph(
                    "<i>Chi tiết kỹ thuật để hỗ trợ đội phát triển khắc phục:</i>",
                    ParagraphStyle(
                        'TechNote',
                        parent=normal_style,
                        fontName=font_name,
                        fontSize=10,
                        textColor=colors.grey,
                        spaceAfter=10
                    )
                )
                story.append(tech_guide_note)
                # Hiển thị chi tiết kỹ thuật gốc
                tech_data = [['Vấn đề kỹ thuật', 'Giải pháp đề xuất']]
                
                for warning in warnings:
                    # Gợi ý giải pháp dựa trên loại cảnh báo
                    solution = "Cần kiểm tra và khắc phục"
                    
                    if 'HTTPS' in warning:
                        solution = "1. Mua/ cài SSL certificate\n2. Cấu hình redirect HTTP → HTTPS\n3. Test trên SSL Labs"
                    elif 'Header' in warning:
                        solution = "Thêm header bảo mật tương ứng trong cấu hình server"
                    elif 'Directory' in warning:
                        solution = "Tắt Directory Listing trong cấu hình nginx/apache"
                    elif 'phiên bản' in warning:
                        solution = "Ẩn server version trong cấu hình server"
                    
                    tech_data.append([warning, solution])
                tech_guide_table = Table(tech_data, colWidths=[4.3*inch, 3.3*inch])
                tech_guide_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#4CAF50')),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                    ('ALIGN', (0, 0), (-1, 0), 'CENTER'),
                    ('ALIGN', (0, 1), (-1, -1), 'LEFT'),
                    ('VALIGN', (0, 1), (-1, -1), 'TOP'),
                    ('FONTNAME', (0, 0), (-1, 0), font_name),
                    ('FONTSIZE', (0, 0), (-1, 0), 9),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#E8F5E9')),
                    ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#A5D6A7')),
                    ('FONTSIZE', (0, 1), (-1, -1), 8),
                    ('FONTNAME', (0, 1), (-1, -1), font_name),
                    ('LEFTPADDING', (0, 1), (-1, -1), 5),
                    ('RIGHTPADDING', (0, 1), (-1, -1), 5),
                ]))
                story.append(tech_guide_table)
            else:
                story.append(Paragraph("Không phát hiện vấn đề bảo mật nghiêm trọng nào.", 
                    ParagraphStyle(
                        'SafeStatus',
                        parent=normal_style,
                        fontName=font_name,
                        textColor=colors.HexColor('#388E3C'),
                        alignment=1  # Center alignment
                    )
                ))
            story.append(Spacer(1, 15))
            story.append(Paragraph("<b>Báo cáo này mang tính đánh giá sơ bộ, không thay thế pentest chuyên sâu</b>", 
                    ParagraphStyle(
                        'TechGuideHeading',
                        parent=heading_style,
                        fontName=font_name,
                        fontSize=11,
                        textColor=colors.HexColor("#050F06"),
                        spaceAfter=5
                    )
                ))
            # 8. Footer
            footer_text = f"Báo cáo được tạo bởi Stark Solution VietNam • Trang 1/1 • {datetime.datetime.now().strftime('%d/%m/%Y %H:%M:%S')}"
            footer = Paragraph(
                footer_text,
                ParagraphStyle(
                    'Footer',
                    parent=normal_style,
                    fontName=font_name,
                    fontSize=8,
                    textColor=colors.grey,
                    alignment=TA_CENTER
                )
            )
            story.append(footer)
            
            # Build PDF
            doc.build(story)
            return True
            
        except ImportError as e:
            if self.parent_window:
                QMessageBox.critical(self.parent_window, "Lỗi", 
                    f"Thư viện ReportLab chưa được cài đặt!\n"
                    f"Chi tiết: {str(e)}\n"
                    "Vui lòng cài đặt bằng lệnh: pip install reportlab")
            return False
        except Exception as e:
            if self.parent_window:
                QMessageBox.critical(self.parent_window, "Lỗi PDF", f"Lỗi khi tạo PDF: {str(e)}")
            return False
    
    def export_html(self, file_path):
        """Xuất báo cáo HTML"""
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="UTF-8">
            <title>Website Security Report</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 40px; background-color: #f5f5f5; }}
                .container {{ max-width: 1000px; margin: 0 auto; background: white; padding: 30px; border-radius: 10px; box-shadow: 0 0 20px rgba(0,0,0,0.1); }}
                .header {{ color: #4CAF50; border-bottom: 3px solid #4CAF50; padding-bottom: 15px; margin-bottom: 30px; }}
                .metric {{ background: #f9f9f9; padding: 20px; margin: 15px 0; border-radius: 8px; border-left: 5px solid #4CAF50; }}
                .warning {{ color: #F44336; background: #ffebee; padding: 10px; border-radius: 5px; margin: 5px 0; }}
                .success {{ color: #4CAF50; }}
                table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
                th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }}
                th {{ background-color: #4CAF50; color: white; font-weight: bold; }}
                tr:hover {{ background-color: #f5f5f5; }}
                .status-ok {{ color: #4CAF50; font-weight: bold; }}
                .status-fail {{ color: #F44336; font-weight: bold; }}
                .footer {{ margin-top: 30px; padding-top: 20px; border-top: 1px solid #ddd; color: #666; text-align: center; font-size: 12px; }}
            </style>
        </head>
        <body>
            <div class="container">
                <h1 class="header">🔐 BÁO CÁO BẢO MẬT WEBSITE</h1>
                
                <div class="metric">
                    <p><strong>Thời gian:</strong> {time.strftime('%H:%M:%S %d/%m/%Y')}</p>
                    <p><strong>URL:</strong> {self.scan_results.get('url', 'N/A')}</p>
                    <p><strong>Điểm bảo mật:</strong> <span class="{'status-ok' if self.scan_results.get('score', 0) >= 70 else 'status-fail'}">{self.scan_results.get('score', 0)}/100</span></p>
                </div>
                
                <h2>TỔNG QUAN</h2>
                <table>
                    <tr>
                        <th>Thông số</th>
                        <th>Giá trị</th>
                        <th>Trạng thái</th>
                    </tr>
                    <tr>
                        <td>Điểm bảo mật</td>
                        <td>{self.scan_results.get('score', 0)}/100</td>
                        <td class="{'status-ok' if self.scan_results.get('score', 0) >= 70 else 'status-fail'}">{self._get_score_status(self.scan_results.get('score', 0))}</td>
                    </tr>
                    <tr>
                        <td>HTTPS</td>
                        <td>{'Có' if self.scan_results.get('https') else 'Không'}</td>
                        <td class="{'status-ok' if self.scan_results.get('https') else 'status-fail'}">{'✓' if self.scan_results.get('https') else '✗'}</td>
                    </tr>
                    <tr>
                        <td>HTTP Code</td>
                        <td>{self.scan_results.get('http_code', '---')}</td>
                        <td>{self._get_http_status(self.scan_results.get('http_code', 0))}</td>
                    </tr>
                    <tr>
                        <td>Thời gian phản hồi</td>
                        <td>{self.scan_results.get('response_time', 0)}ms</td>
                        <td class="{'status-ok' if self.scan_results.get('response_time', 1000) < 1000 else 'status-fail'}">{'✓ Tốt' if self.scan_results.get('response_time', 1000) < 1000 else '⚠ Chậm'}</td>
                    </tr>
                    <tr>
                        <td>Trạng thái</td>
                        <td>{'ONLINE' if self.scan_results.get('online') else 'OFFLINE'}</td>
                        <td class="{'status-ok' if self.scan_results.get('online') else 'status-fail'}">{'✓' if self.scan_results.get('online') else '✗'}</td>
                    </tr>
                </table>
                
                <h2>SECURITY HEADERS</h2>
                <table>
                    <tr><th>Header</th><th>Giá trị</th><th>Trạng thái</th></tr>
        """
        
        headers = self.scan_results.get('headers', {})
        important_headers = ["Strict-Transport-Security", "X-Frame-Options", 
                           "X-Content-Type-Options", "Content-Security-Policy"]
        
        for header in important_headers:
            value = headers.get(header)
            has_header = bool(value)
            display_value = value or "Thiếu"
            status_class = "status-ok" if has_header else "status-fail"
            status_icon = "✓" if has_header else "✗"
            html += f"<tr><td>{header}</td><td>{display_value}</td><td class='{status_class}'>{status_icon}</td></tr>"
        
        html += """
                </table>
                
                <h2>⚠️ CẢNH BÁO BẢO MẬT</h2>
                <div>
        """
        
        warnings = self.scan_results.get('warnings', [])
        if warnings:
            for warning in warnings:
                html += f"<div class='warning'>• {warning}</div>"
        else:
            html += "<div class='success'>✓ Không phát hiện rủi ro nghiêm trọng.</div>"
        
        html += """
                </div>
                
                <h2>ĐỀ XUẤT CẢI THIỆN</h2>
                <ul>
        """
        
        recommendations = self.scan_results.get('recommendations', [])
        if recommendations:
            for rec in recommendations:
                html += f"<li>{rec}</li>"
        else:
            html += "<li>Website của bạn có bảo mật tốt! Tiếp tục duy trì và cập nhật thường xuyên.</li>"
        
        html += """
                </ul>
                
                <div class="footer">
                    <p>Báo cáo được tạo bởi Security Scanner Pro • {}</p>
                </div>
            </div>
        </body>
        </html>
        """.format(datetime.datetime.now().strftime('%d/%m/%Y %H:%M:%S'))
        
        with open(file_path, 'w', encoding='utf-8') as f:
            f.write(html)
        return True
    
    def export_json(self, file_path):
        """Xuất báo cáo JSON"""
        with open(file_path, 'w', encoding='utf-8') as f:
            json.dump(self.scan_results, f, indent=2, ensure_ascii=False)
        return True
    
    def export_text(self, file_path):
        """Xuất báo cáo văn bản thuần"""
        with open(file_path, 'w', encoding='utf-8') as f:
            f.write("=" * 60 + "\n")
            f.write("BÁO CÁO BẢO MẬT WEBSITE\n")
            f.write("=" * 60 + "\n\n")
            
            f.write(f"Thời gian: {time.strftime('%H:%M:%S %d/%m/%Y')}\n")
            f.write(f"URL: {self.scan_results.get('url', 'N/A')}\n")
            f.write(f"Điểm bảo mật: {self.scan_results.get('score', 0)}/100\n")
            f.write(f"Trạng thái: {'ONLINE' if self.scan_results.get('online') else 'OFFLINE'}\n\n")
            
            f.write("-" * 60 + "\n")
            f.write("TỔNG QUAN:\n")
            f.write("-" * 60 + "\n")
            f.write(f"HTTPS: {'Có' if self.scan_results.get('https') else 'Không'}\n")
            f.write(f"HTTP Code: {self.scan_results.get('http_code', '---')}\n")
            f.write(f"Thời gian phản hồi: {self.scan_results.get('response_time', 0)}ms\n\n")
            
            f.write("SECURITY HEADERS:\n")
            headers = self.scan_results.get('headers', {})
            important_headers = ["Strict-Transport-Security", "X-Frame-Options", 
                               "X-Content-Type-Options", "Content-Security-Policy"]
            
            for header in important_headers:
                value = headers.get(header)
                status = "[CÓ]" if value else "[THIẾU]"
                f.write(f"  {header}: {value or 'Không có'} {status}\n")
            
            f.write("\n")
            f.write("-" * 60 + "\n")
            f.write("CẢNH BÁO:\n")
            f.write("-" * 60 + "\n")
            
            warnings = self.scan_results.get('warnings', [])
            if warnings:
                for warning in warnings:
                    f.write(f"• {warning}\n")
            else:
                f.write("Không có cảnh báo nghiêm trọng.\n")
            
            f.write("\n")
            f.write("-" * 60 + "\n")
            f.write("ĐỀ XUẤT:\n")
            f.write("-" * 60 + "\n")
            
            recommendations = self.scan_results.get('recommendations', [])
            if recommendations:
                for rec in recommendations:
                    f.write(f"• {rec}\n")
            else:
                f.write("Website có bảo mật tốt.\n")
            
            f.write("\n" + "=" * 60 + "\n")
            f.write(f"Báo cáo được tạo: {datetime.datetime.now().strftime('%d/%m/%Y %H:%M:%S')}\n")
            f.write("=" * 60 + "\n")
        
        return True
    
    # ===== HELPER METHODS =====
    
    def _register_vietnamese_font(self):
        """Đăng ký font tiếng Việt cho PDF"""
        try:
            # Thử các font phổ biến trên Windows
            font_paths = [
                "C:/Windows/Fonts/arial.ttf",
                "C:/Windows/Fonts/tahoma.ttf",
                "C:/Windows/Fonts/times.ttf",
            ]
            
            for font_path in font_paths:
                if os.path.exists(font_path):
                    font_name = os.path.basename(font_path).split('.')[0]
                    print(f"Đang dùng font: {font_name}")
                    pdfmetrics.registerFont(TTFont(font_name, font_path))
                    return font_name
            print("Không tìm thấy font, dùng Helvetica")
        except:
            pass
        
        return "Helvetica"  # Fallback
    
    def _get_score_status(self, score):
        """Xác định trạng thái dựa trên điểm"""
        if score >= 90:
            return "RẤT TỐT"
        elif score >= 70:
            return "KHÁ"
        elif score >= 50:
            return "TRUNG BÌNH"
        elif score >= 30:
            return "YẾU"
        else:
            return "RẤT YẾU"
    
    def _get_http_status(self, code):
        """Xác định trạng thái HTTP code"""
        if 200 <= code < 300:
            return "THÀNH CÔNG"
        elif 300 <= code < 400:
            return "CHUYỂN HƯỚNG"
        elif 400 <= code < 500:
            return "LỖI CLIENT"
        elif 500 <= code < 600:
            return "LỖI SERVER"
        else:
            return "KHÔNG XÁC ĐỊNH"