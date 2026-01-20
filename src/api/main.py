from fastapi import FastAPI
from routers import alerts

app = FastAPI()
app.include_router(alerts.router)
