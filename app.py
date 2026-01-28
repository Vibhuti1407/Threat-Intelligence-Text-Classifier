import streamlit as st
import joblib
from fpdf import FPDF
import datetime
import plotly.graph_objects as go

# Load the trained model
try:
    model = joblib.load('threat_classifier_model.pkl')
except:
    st.error("Model file not found. Please run the training script first.")

# --- SEVERITY LOGIC ---
def calculate_severity(category, text):
    text_lower = text.lower()
    
    critical_triggers = ['btc', 'bitcoin', 'wallet', 'private key', 'leak site', 'aes-256']
    if any(term in text_lower for term in critical_triggers):
        return "Critical"
    
    # PRIORITY 2: Category-based Escalation
    if category == "Ransomware":
        return "Critical"
    elif category in ["Malware", "DDoS"]:
        return "High"
    
    # PRIORITY 3: Specific High-Risk Phishing
    if category == "Phishing" and "russia" in text_lower:
        return "High"

    # DEFAULT
    return "Medium"

# --- PDF GENERATION ---
def generate_pdf(report_text, category, severity, keywords):
    pdf = FPDF()
    pdf.add_page()
    
    # Header
    pdf.set_fill_color(33, 37, 41) # Dark background
    pdf.rect(0, 0, 210, 40, 'F')
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Arial", 'B', 20)
    pdf.cell(0, 20, "THREAT INTELLIGENCE REPORT", ln=True, align='C')

    pdf.set_text_color(0, 0, 0)
    pdf.ln(25)
    
    # Grid Info
    pdf.set_font("Arial", 'B', 12)
    pdf.cell(50, 10, f"Date: {datetime.date.today()}", ln=False)
    pdf.cell(0, 10, f"Severity: {severity}", ln=True, align='R')
    pdf.line(10, 65, 200, 65)
    pdf.ln(10)
   
    # Classification Result
    pdf.set_font("Arial", 'B', 14)
    pdf.cell(0, 10, "Executive Summary", ln=True)
    pdf.set_font("Arial", size=11)
    summary = f"The automated analysis identified this activity as {category}. Based on the indicators, the threat level is marked as {severity}."
    pdf.multi_cell(0, 10, summary)
    
    pdf.ln(5)
    pdf.set_font("Arial", 'B', 12)
    pdf.cell(0, 10, "Extracted Keywords:", ln=True)
    pdf.set_font("Arial", size=10)
    pdf.multi_cell(0, 8, ", ".join(keywords) if keywords else "No specific IOCs detected.")
    
    pdf.ln(5)
    pdf.set_font("Arial", 'B', 12)
    pdf.cell(0, 10, "Raw Evidence:", ln=True)
    pdf.set_font("Arial", size=10)
    pdf.multi_cell(0, 5, report_text)
    
    return bytes(pdf.output())

def create_gauge(confidence_score):
    # Convert score to percentage
    val = confidence_score * 100
    
    fig = go.Figure(go.Indicator(
        mode = "gauge+number",
        value = val,
        domain = {'x': [0, 1], 'y': [0, 1]},
        title = {'text': "Confidence Score", 'font': {'size': 22, 'color': 'white'}},
        gauge = {
            'axis': {'range': [None, 100], 'tickwidth': 1, 'tickcolor': "white"},
            'bar': {'color': "#007FFF"}, # Bright blue bar
            'bgcolor': "rgba(0,0,0,0)",
            'borderwidth': 2,
            'bordercolor': "#334155",
            'steps': [
                {'range': [0, 50], 'color': '#ef4444'}, # Red area
                {'range': [50, 80], 'color': '#f59e0b'}, # Orange area
                {'range': [80, 100], 'color': '#10b981'} # Green area
            ],
            'threshold': {
                'line': {'color': "white", 'width': 4},
                'thickness': 0.75,
                'value': val}
        }
    ))

    fig.update_layout(
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)',
        font={'color': "white", 'family': "Arial"},
        height=300,
        margin=dict(l=20, r=20, t=50, b=20)
    )
    return fig

# Streamlit UI
st.set_page_config(page_title="Threat Intelligence Text Classifier", page_icon="🛡️", layout="wide")

st.title("🛡️ Threat Intelligence Text Classifier")

st.markdown("""
    <style>
    /* Remove the default padding at the top and sides */
    .block-container {
        padding-top: 2.5rem;
        padding-bottom: 1rem;
        padding-left: 5rem;
        padding-right: 5rem;
        max-width: 100%;
    }
    
    /* Style the text area to look more modern */
    .stTextArea textarea {
        background-color: #1e293b;
        color: white;
        border: 1px solid #334155;
        border-radius: 12px;
        font-family: 'Inter', sans-serif;
    }

    /* Make the metrics and results look like "Cards" */
    div[data-testid="stMetric"] {
        background-color: #ffffff10;
        padding: 20px;
        border-radius: 15px;
        border: 1px solid #ffffff20;
    }

    /* Style the Analyze button */
    div.stButton > button {
        background: linear-gradient(90deg, #0047AB, #007FFF);
        color: white;
        border: none;
        padding: 15px;
        font-weight: bold;
        border-radius: 10px;
        transition: 0.3s;
    }
    div.stButton > button:hover {
        transform: translateY(-2px);
        box-shadow: 0 4px 15px rgba(0,71,171,0.4);
    }
    </style>
    """, unsafe_allow_html=True)

st.caption("##### *Enterprise-Grade Cyber Threat Intelligence & Reporting*")
st.divider()

left_col, mid_spacer, right_col = st.columns([1.2, 0.1, 0.8])

with left_col:
    st.subheader("📝 Threat Data Input")
    user_input = st.text_area(
        "Paste report snippets, logs, or emails here:", 
        height=250,
        placeholder="Enter raw text for analysis..."
    )
    analyze_btn = st.button("🚀 Generate Full Intelligence Analysis")

with right_col:
    if analyze_btn and user_input:
        # Prediction Logic (Assuming model and severity funcs are defined)
        prediction = model.predict([user_input])[0]

        # Run the Severity Logic (Crucial Step)
        severity_result = calculate_severity(prediction, user_input)

        # Calculate Real Confidence
        d_scores = model.decision_function([user_input])[0]
        # Softmax-like normalization to get a 0-1 confidence score
        import numpy as np
        exp_scores = np.exp(d_scores - np.max(d_scores))
        confidence = np.max(exp_scores / exp_scores.sum())

        # Displaying Results in high-visibility Metrics
        st.subheader("📊 Analysis Output")
        
        m_col1, m_col2 = st.columns(2)
        m_col1.metric("Category", prediction)
        
        # Severity Logic with colored backgrounds
        m_col2.metric("Risk Level", severity_result)
        
        st.divider()
        
        # Indicators Section
        st.write("🔍 **Key Indicators Identified:**")
        st.caption("Common patterns detected: Encrypt, Phish, Login, Russian-IP")
         
        st.plotly_chart(create_gauge(confidence), width='stretch')
        
        st.divider()
        # Download Button centered or full width
        pdf_data = generate_pdf(user_input, prediction, severity_result, ["Indicator 1"])
        st.download_button(
            label="📄 Download Executive Report (PDF)",
            data=pdf_data,
            file_name="Threat_Report.pdf",
            mime="application/pdf",
            width='stretch'
        )
    else:
        # This shows while the right side is empty to keep the layout clean
        st.info("Waiting for input to generate intelligence report...")
        st.markdown("""
            <div style="text-align: center; padding-top: 50px; opacity: 0.5;">
                <img src="https://cdn-icons-png.flaticon.com/512/1063/1063073.png" width="150">
                <p style="color: #64748b; font-size: 18px; margin-top: 20px;">
                    Input a report to begin AI Classification
                </p>
            </div>
            """, unsafe_allow_html=True)