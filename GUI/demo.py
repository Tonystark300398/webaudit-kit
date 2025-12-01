# desktop_scanner.py
import customtkinter as ctk
from main import normalize_url, check_status

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

app = ctk.CTk()
app.geometry("800x600")
app.title("Website Security Scanner")

# UI Components
frame = ctk.CTkFrame(app)
frame.pack(pady=20, padx=20, fill="both", expand=True)

label = ctk.CTkLabel(frame, text="🔐 Website Security Scanner", 
                     font=("Arial", 24))
label.pack(pady=12)

entry = ctk.CTkEntry(frame, placeholder_text="Nhập URL...", width=400)
entry.pack(pady=12)

def scan_callback():
    url = entry.get()
    result = check_status(url)
    
    # Hiển thị kết quả
    result_text.configure(text=f"Status: {result['http_code']}\nTime: {result['response_time_ms']}ms")

button = ctk.CTkButton(frame, text="Quét", command=scan_callback)
button.pack(pady=12)

result_text = ctk.CTkTextbox(frame, width=400, height=200)
result_text.pack(pady=12)

app.mainloop()