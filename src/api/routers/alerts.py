from fastapi import APIRouter
import joblib
import pandas as pd

router = APIRouter(prefix="/alerts", tags=["alerts"])

model = joblib.load("../model/best_model.pkl")
scaler = joblib.load("../model/scaler.pkl")

@router.post("/")
def get_alert(features: dict):
    df = pd.DataFrame([features])
    df_scaled = scaler.transform(df)
    prediction = model.predict(df_scaled)[0]
    return {"alert": int(prediction)}


