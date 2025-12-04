# report.py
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
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont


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
            
            # 3. Tổng quan
            story.append(Paragraph("<b>TỔNG QUAN</b>", heading_style))
            
            # Tính điểm và trạng thái
            score = self.scan_results.get('score', 0)
            score_status = self._get_score_status(score)
            
            # # Tạo table tổng quan
            overview_data = [
                ['Thông số', 'Giá trị', 'Trạng thái'],
                ['Điểm bảo mật', f"{score}/100", score_status],
                ['HTTPS', 'Có' if self.scan_results.get('https') else 'Không', 
                 'ĐẠT' if self.scan_results.get('https') else 'KHÔNG ĐẠT'],
                ['HTTP Code', str(self.scan_results.get('http_code', '---')), 
                 self._get_http_status(self.scan_results.get('http_code', 0))],
                ['Thời gian phản hồi', f"{self.scan_results.get('response_time', 0)}ms", 
                 'Tốt' if self.scan_results.get('response_time', 1000) < 1000 else 'Chậm'],
                ['Trạng thái', 'ONLINE' if self.scan_results.get('online') else 'OFFLINE', 
                 'ĐẠT' if self.scan_results.get('online') else 'KHÔNG ĐẠT']
            ]
            # Tạo table tổng quan - Phiên bản chuyên nghiệp
            overview_table = Table(overview_data, colWidths=[2*inch, 2*inch, 1.5*inch])
            overview_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#4CAF50')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), font_name),
                ('FONTSIZE', (0, 0), (-1, 0), 11),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 10),
                ('BACKGROUND', (0, 1), (-1, -1), colors.white),
                ('GRID', (0, 0), (-1, -1), 1, colors.grey),
                ('FONTSIZE', (0, 1), (-1, -1), 9),
                ('FONTNAME', (0, 1), (-1, -1), font_name),
            ]))
            
            story.append(overview_table)
            story.append(Spacer(1, 15))
            
            # 4. Security Headers
            story.append(Paragraph("<b>SECURITY HEADERS</b>", heading_style))
            
            headers = self.scan_results.get('headers', {})
            if headers:
                headers_data = [['Header', 'Giá trị', 'Trạng thái']]
                important_headers = ["Strict-Transport-Security", "X-Frame-Options", 
                                   "X-Content-Type-Options", "Content-Security-Policy"]
                
                for header in important_headers:
                    value = headers.get(header)
                    has_header = bool(value)
                    display_value = value[:50] + "..." if value and len(value) > 50 else (value or "Thiếu")
                    status = "ĐẠT" if has_header else "KHÔNG ĐẠT"
                    headers_data.append([header, display_value, status])
                
                headers_table = Table(headers_data, colWidths=[2.5*inch, 2.5*inch, 0.8*inch])
                headers_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#2196F3')),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                    ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                    ('ALIGN', (2, 1), (2, -1), 'CENTER'),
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
            else:
                story.append(Paragraph("Không có thông tin headers", normal_style))
            
            story.append(Spacer(1, 15))
            
            # 5. Cảnh báo bảo mật
            story.append(Paragraph("<b>CẢNH BÁO BẢO MẬT</b>", heading_style))
            
            warnings = self.scan_results.get('warnings', [])
            if warnings:
                for warning in warnings:
                    warning_text = f"• {warning}"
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
            story.append(Paragraph("<b>ĐỀ XUẤT CẢI THIỆN</b>", heading_style))
            
            recommendations = self.scan_results.get('recommendations', [])
            if recommendations:
                for rec in recommendations:
                    rec_para = Paragraph(f"• {rec}", ParagraphStyle(
                        'Recommendation',
                        parent=normal_style,
                        fontName=font_name,
                        textColor=colors.HexColor('#4CAF50'),
                        leftIndent=15
                    ))
                    story.append(rec_para)
            else:
                story.append(Paragraph("Website của bạn có bảo mật tốt! Tiếp tục duy trì và cập nhật thường xuyên.", normal_style))
            
            story.append(Spacer(1, 15))
            
            # 7. Thông tin thêm
            story.append(Paragraph("<b>THÔNG TIN THÊM</b>", heading_style))
            
            server = self.scan_results.get('server', 'Không xác định')
            story.append(Paragraph(f"<b>Server:</b> {server}", normal_style))
            
            dirs = self.scan_results.get('directory_listing', [])
            if dirs:
                story.append(Paragraph(f"<b>Directory Listing:</b> Phát hiện {len(dirs)} thư mục", normal_style))
            else:
                story.append(Paragraph("<b>Directory Listing:</b> Không phát hiện", normal_style))
            
            # 8. Footer
            story.append(Spacer(1, 25))
            footer_text = f"Báo cáo được tạo bởi Security Scanner Pro • Trang 1/1 • {datetime.datetime.now().strftime('%d/%m/%Y %H:%M:%S')}"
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
                
                <h2>📊 TỔNG QUAN</h2>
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
                
                <h2>🛡️ SECURITY HEADERS</h2>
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
                
                <h2>💡 ĐỀ XUẤT CẢI THIỆN</h2>
                <ul>
        """
        
        recommendations = self.scan_results.get('recommendations', [])
        if recommendations:
            for rec in recommendations:
                html += f"<li>{rec}</li>"
        else:
            html += "<li>✓ Website của bạn có bảo mật tốt! Tiếp tục duy trì và cập nhật thường xuyên.</li>"
        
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
                "C:/Windows/Fonts/segoeui.ttf",
                "C:/Windows/Fonts/seguisym.ttf",  # Segoe UI Symbol (có icon)
                "C:/Windows/Fonts/seguiemj.ttf",
            ]
            
            for font_path in font_paths:
                if os.path.exists(font_path):
                    font_name = os.path.basename(font_path).split('.')[0]
                    pdfmetrics.registerFont(TTFont(font_name, font_path))
                    return font_name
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
            return "Thành công"
        elif 300 <= code < 400:
            return "Chuyển hướng"
        elif 400 <= code < 500:
            return "Lỗi client"
        elif 500 <= code < 600:
            return "Lỗi server"
        else:
            return "Không xác định"