# check_file_content.py
import os

file_path = r"C:\Users\HIEU KAWAI\Desktop\Website-Scanner\GUI\components.py"

print(f"Checking file: {file_path}")
print(f"File exists: {os.path.exists(file_path)}")
print(f"File size: {os.path.getsize(file_path)} bytes")

print("\n" + "="*50)
print("FIRST 1000 CHARACTERS OF FILE:")
print("="*50)

with open(file_path, 'r', encoding='utf-8') as f:
    content = f.read()
    print(content[:1000])
    
print("\n" + "="*50)
print("CHECKING FOR CLASS DEFINITIONS:")
print("="*50)

# Tìm tất cả class
import re
classes = re.findall(r'class\s+(\w+)', content)
if classes:
    print(f"Found {len(classes)} class(es):")
    for cls in classes:
        print(f"  - {cls}")
else:
    print("NO CLASS FOUND IN FILE!")
    
print("\n" + "="*50)
print("FULL FILE CONTENT (if small):")
print("="*50)
if len(content) < 2000:
    print(content)