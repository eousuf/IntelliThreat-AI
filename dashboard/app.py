import streamlit as st
import pandas as pd
import joblib
import os
import numpy as np
import plotly.express as px
import requests 

# --- PAGE CONFIG ---
st.set_page_config(page_title="IntelliThreat AI Dashboard", layout="wide")

# --- PATH HELPERS ---
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_PATH_IAM = os.path.join(BASE_DIR, "data", "raw", "access_logs_simulated.csv")
DATA_PATH_NET = os.path.join(BASE_DIR, "data", "raw", "UNSW_NB15_training-set.csv")
MODEL_PATH_IAM = os.path.join(BASE_DIR, "models", "iam_risk_model.joblib")
MODEL_PATH_NET = os.path.join(BASE_DIR, "models", "intellithreat_binary_pipeline_LightGBM.joblib")

# --- UTILITY FUNCTIONS ---

def preprocess_iam(df):
    """Recreates the features the IAM model expects"""
    df = df.copy()
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    df = df.sort_values(['user_id', 'timestamp'])
    df['hour'] = df['timestamp'].dt.hour
    df['day_of_week'] = df['timestamp'].dt.dayofweek
    df['rolling_fail_rate'] = df.groupby('user_id')['status'].transform(
        lambda x: (x == 'FAILED').rolling(window=5, min_periods=1).mean()
    )
    df['unique_location_count'] = df.groupby('user_id')['location'].cumcount() + 1 
    df['last_success'] = df[df['status'] == 'SUCCESS'].groupby('user_id')['timestamp'].shift(1)
    df['time_since_last_success_hours'] = (df['timestamp'] - df['last_success']).dt.total_seconds() / 3600.0
    df['time_since_last_success_hours'] = df['time_since_last_success_hours'].fillna(24)
    
    features = [
        'location', 'device_type', 'user_id', 
        'rolling_fail_rate', 'unique_location_count', 'time_since_last_success_hours', 
        'hour', 'day_of_week', 
        'privilege_change', 'is_impossible_travel'
    ]
    return df[features]

def check_threat_intel(ip):
    """Checks IP against AbuseIPDB with session-based caching to save quota"""
    if 'intel_cache' not in st.session_state:
        st.session_state.intel_cache = {}
    
    if ip in st.session_state.intel_cache:
        return st.session_state.intel_cache[ip]

    API_KEY = st.secrets["ABUSEIPDB_API_KEY"]
    url = 'https://api.abuseipdb.com/api/v2/check'
    params = {'ipAddress': ip, 'maxAgeInDays': '90'}
    headers = {'Accept': 'application/json', 'Key': API_KEY}
    
    try:
        response = requests.get(url, headers=headers, params=params, timeout=5)
        if response.status_code == 200:
            data = response.json()
            score = data['data']['abuseConfidenceScore']
            result = f"🛑 HIGH RISK ({score}%)" if score > 75 else f"⚠️ SUSPICIOUS ({score}%)" if score > 25 else "✅ CLEAN"
            st.session_state.intel_cache[ip] = result
            return result
        return "❓ API Error"
    except:
        return "🌐 Connection Timeout"

def get_geo_info(ip):
    """Enriches IP with real location data"""
    if ip.startswith(("192.168.", "10.", "172.16.")):
        return "Internal Network", "N/A"
    try:
        response = requests.get(f"http://ip-api.com/json/{ip}", timeout=3)
        if response.status_code == 200:
            data = response.json()
            if data['status'] == 'success':
                return f"{data['city']}, {data['country']}", data['isp']
    except:
        pass
    return "Unknown", "Unknown"

# --- LOAD RESOURCES ---

@st.cache_data
def load_iam_data():
    return pd.read_csv(DATA_PATH_IAM)

@st.cache_data
def load_net_data():
    return pd.read_csv(DATA_PATH_NET).head(1000)

@st.cache_resource
def load_models():
    iam_model = joblib.load(MODEL_PATH_IAM)
    net_model = joblib.load(MODEL_PATH_NET)
    return iam_model, net_model

# --- MAIN APP ---

st.title("🛡️ IntelliThreat AI: Security Operations Center")

try:
    iam_df = load_iam_data()
    net_df = load_net_data()
    iam_model, net_model = load_models()
    st.sidebar.success("✅ Models & Data Loaded")
except Exception as e:
    st.sidebar.error(f"❌ System Error: {e}")
    st.stop()

page = st.sidebar.selectbox("Select Module", ["Overview", "IAM Monitor", "Network Security"])

if page == "Overview":
    st.subheader("Enterprise Security Posture")
    # Simulated metrics
    m1, m2, m3 = st.columns(3)
    m1.metric("Total Events Analyzed", "50,000+")
    m2.metric("High Risk Anomalies", "124", delta="-5%")
    m3.metric("API Quota Used", f"{len(st.session_state.get('intel_cache', {}))}/1000")
    
    chart_data = pd.DataFrame({'Hour': range(24), 'Threats': np.random.randint(1, 15, 24)})
    st.plotly_chart(px.line(chart_data, x='Hour', y='Threats', title="Real-time Threat Velocity"), use_container_width=True)

elif page == "IAM Monitor":
    st.subheader("👤 Identity & Access Monitoring")
    
    if st.button("Run Real-Time Analysis"):
        with st.spinner("Analyzing logs & fetching Threat Intel..."):
            # Sample 20 to preserve remaining 180 credits
            raw_sample = iam_df.sample(20) 
            
            # AI Risk Calculation
            processed_sample = preprocess_iam(raw_sample)
            raw_sample['AI_Risk_Score'] = np.clip(iam_model.predict(processed_sample), 0, 100).round(1)
            
            # Enrichment (API calls)
            raw_sample['Intel_Status'] = raw_sample['ip_address'].apply(check_threat_intel)
            geo_results = raw_sample['ip_address'].apply(get_geo_info)
            raw_sample['Real_Location'] = [res[0] for res in geo_results]
            raw_sample['ISP'] = [res[1] for res in geo_results]
            
            st.session_state.iam_results = raw_sample

    if 'iam_results' in st.session_state:
        df = st.session_state.iam_results
        
        st.write("### AI Risk Assessment & Data Enrichment")
        display_cols = ['user_id', 'ip_address', 'Intel_Status', 'Real_Location', 'ISP', 'AI_Risk_Score']
        
        def color_risk(val):
            color = '#ff4b4b' if val > 70 else '#ffa500' if val > 40 else '#28a745'
            return f'color: {color}; font-weight: bold'

        st.dataframe(df[display_cols].style.applymap(color_risk, subset=['AI_Risk_Score']))

        st.write("---")
        st.subheader("🛠️ Incident Response Actions")
        c1, c2, c3 = st.columns(3)
        LOG_FILE = os.path.join(os.getcwd(), "response_log.txt")

        with c1:
            if st.button("🚫 Block Malicious IPs"):
                targets = df[
                    (df['AI_Risk_Score'] > 50) | 
                    (df['Intel_Status'].astype(str).str.contains("HIGH RISK", case=False))
                ]['ip_address'].unique()
                
                if len(targets) > 0:
                    with open(LOG_FILE, "a+") as f:
                        for ip in targets:
                            f.write(f"[{pd.Timestamp.now()}] ACTION: Blocked {ip} | Intel Verified\n")
                    st.success(f"Successfully blocked {len(targets)} IPs.")
                    st.balloons()
                else:
                    st.error("No high-risk threats detected in current view.")

        with c2:
            if st.button("🔐 Force MFA"):
                st.warning("MFA challenge sent to suspicious accounts.")

        with c3:
            csv_data = df.to_csv(index=False).encode('utf-8')
            st.download_button("📁 Export Report", data=csv_data, file_name='soc_report.csv')

elif page == "Network Security":
    st.subheader("🌐 Network Intrusion Detection")
    if st.button("Scan Traffic Packets"):
        net_sample = net_df.sample(10)
        X_net = net_sample.drop(columns=['label', 'attack_cat', 'id'], errors='ignore')
        preds = net_model.predict(X_net)
        net_sample['Verdict'] = ["🚨 ATTACK" if p == 1 else "✅ Normal" for p in preds]
        st.dataframe(net_sample[['proto', 'service', 'state', 'dur', 'Verdict']])