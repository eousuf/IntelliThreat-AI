🛡️ IntelliThreat AI: Advanced SOC Detection & Response
IntelliThreat AI is a multi-layered security platform that uses Machine Learning to detect network intrusions and identity-based anomalies. It features a real-time SOC (Security Operations Center) dashboard, automated incident response, and live threat intelligence enrichment.

🔗 [Live Dashboard Demo (Link your Streamlit Cloud here)]
GitHub Repository: https://github.com/eousuf/IntelliThreat-AI

🏗️ The Backend Stack
Language: Python 3.13

Frontend/Dashboard: Streamlit (For real-time visualization and analyst interaction)

API/Backend: FastAPI (Standardized alert routing and detection endpoints)

ML Engines: LightGBM (Network Security), RandomForest/Pipelines (IAM Risk)

Threat Intel: AbuseIPDB V2 API

Geolocation: IP-API (JSON-based Geo-lookup)

Serialization: Joblib (For model persistence and artifact loading)

📊 Project Workflow: From Data to Defense
Step 1: Data Acquisition & Synthesis
We began by gathering two types of security data:

Network Intrusion: Utilized the UNSW-NB15 dataset, featuring modern attack vectors like Exploits, Fuzzers, and Reconnaissance.

Identity (IAM) Logs: Since real corporate logs are sensitive, we used notebooks/IAM_Analysis.ipynb to generate a synthetic dataset of 50,000 records.

Generation Logic: We scripted "Impossible Travel" anomalies (logins from two countries within minutes) and brute-force patterns.

Output: data/raw/access_logs_simulated.csv.

Step 2: Machine Learning Training
We trained two distinct "brains" for the system:

IAM Risk Model: Inside IAM_Analysis.ipynb, we calculated behavioral features like rolling_fail_rate. We used a Scikit-Learn Pipeline to handle scaling and encoding simultaneously.

Network Detection: In IntelliThreat_training.ipynb, we used LightGBM to classify network packets as "Normal" or "Attack."

Artifacts: The models were exported as .joblib files into the /models directory so the dashboard can load them instantly without retraining.

Step 3: Intelligence Enrichment (External APIs)
To provide real-world context, we integrated:

AbuseIPDB: We generated a V2 API Key to check the "Abuse Confidence Score" of any suspicious IP. If an IP has been reported 100+ times globally, it is flagged as 🛑 HIGH RISK.

Geo-IP Lookup: Using the IP-API, we resolve IP addresses to physical cities and countries, allowing the AI to detect geographic anomalies.

Step 4: Dashboard & Automated Response
The dashboard/app.py brings everything together:

Real-time Analysis: Analysts can sample live logs and run them through the loaded models.

Incident Response: We implemented a "Block IP" mechanism. When clicked, high-risk IPs are identified by the AI and automatically written to response_log.txt.

Audit Trail: This log acts as a forensic record of every action taken by the security team.

📁 Directory Structure
dashboard/: Streamlit UI (app.py) and simulation scripts.

data/: Raw and processed security logs.

models/: Pre-trained .joblib models (The project's "Brains").

notebooks/: Jupyter notebooks used for data science and training.

src/: Backend FastAPI logic and detection engines.

🛠️ Installation & Usage
1. Clone the Repo: git clone https://github.com/eousuf/IntelliThreat-AI

2. Install Dependencies: pip install -r requirements.txt

3. Setup API Key: Add your AbuseIPDB key to st.secrets or an environment variable.

4. Run Dashboard: streamlit run dashboard/app.py