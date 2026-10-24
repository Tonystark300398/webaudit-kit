from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse
import os
import sys

# Add project root to path
project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, project_root)

router = APIRouter()

@router.get("/scan", response_class=HTMLResponse)
async def scan_page(request: Request):
    template_path = os.path.join(project_root, "web_app", "templates", "scan.html")
    with open(template_path, 'r', encoding='utf-8') as f:
        return f.read()
