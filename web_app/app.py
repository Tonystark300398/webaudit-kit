from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
import uvicorn
import os
import sys

# Add project root to path
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, project_root)

from web_app.routers import scan, api

app = FastAPI(title="Website Security Scanner", version="2.0")

# CORS middleware
from fastapi.middleware.cors import CORSMiddleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Get absolute paths
static_dir = os.path.join(project_root, "web_app", "static")
templates_dir = os.path.join(project_root, "web_app", "templates")

# Mount static files
app.mount("/static", StaticFiles(directory=static_dir), name="static")

# Include routers
app.include_router(scan.router, tags=["pages"])
app.include_router(api.router, prefix="/api", tags=["api"])

@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    template_path = os.path.join(templates_dir, "index.html")
    with open(template_path, 'r', encoding='utf-8') as f:
        return f.read()

if __name__ == "__main__":
    uvicorn.run("web_app.app:app", host="0.0.0.0", port=8000, reload=True)
