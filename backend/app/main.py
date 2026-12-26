from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router
from app.api.demo import router as demo_router
from app.api.scam_dna import router as scam_dna_router
from app.api.analysis import router as analysis_router
from app.api.assistant import router as assistant_router
from app.api.billing import router as billing_router
from app.core.config import get_settings

settings = get_settings()

app = FastAPI(title=settings.app_name, version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["*"],
)
app.include_router(router)
app.include_router(demo_router)
app.include_router(scam_dna_router)
app.include_router(analysis_router)
app.include_router(assistant_router)
app.include_router(billing_router)
