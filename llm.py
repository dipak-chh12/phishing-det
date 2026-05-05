import os
from dotenv import load_dotenv
from openai import OpenAI

load_dotenv()

API_KEY = os.getenv("OPENROUTER_API_KEY")

client = OpenAI(
    api_key=API_KEY,
    base_url="https://openrouter.ai/api/v1"
)

def generate_analysis(url, prediction, confidence, features):
    if not API_KEY:
        return "<p>API key not found. Check your .env file.</p>"

    risk = "Phishing" if prediction == 1 else "Legitimate"

    prompt = f"""
You are a professional cybersecurity analyst.

Your job is to generate a highly structured, visually rich HTML report.

URL: {url}

Machine Learning Algorithm Result:
- Prediction: {risk}
- Confidence: {round(confidence*100,2)}%

Signals:
- Suspicious words: {features.get("phish_hints", 0)}
- Number of dots: {features.get("nb_dots", 0)}
- Uses IP: {features.get("ip", 0)}
- URL length: {features.get("length_url", 0)}
- Shortened URL: {features.get("shortening_service", 0)}

IMPORTANT RULES:
- Output ONLY valid HTML
- Do NOT use markdown
- Use classes exactly as given
- Keep it structured, dense, and informative

STRUCTURE:

<div class="block">
  <h3>Overall Assessment</h3>
  <span class="pill {"safe" if prediction==0 else "danger"}">
    {"Safe" if prediction==0 else "High Risk"}
  </span>
  <p>Explain overall conclusion in 2-3 lines.</p>
</div>

<div class="block">
  <h3>Confidence Analysis</h3>
  <span class="pill info">Confidence: {round(confidence*100,2)}%</span>
  <p>Explain reliability of the machine learning decision.</p>
</div>

<div class="block">
  <h3>Key Risk Indicators</h3>
  <ul>
    <li><span class="pill warn">Indicator</span> Explanation</li>
    <li><span class="pill danger">Indicator</span> Explanation</li>
  </ul>
</div>

<div class="block">
  <h3>Detailed Breakdown</h3>
  <table>
    <tr>
      <th>Factor</th>
      <th>Observation</th>
      <th>Impact</th>
    </tr>
    <tr>
      <td>Example</td>
      <td>Value</td>
      <td>High</td>
    </tr>
  </table>
</div>

<div class="block">
  <h3>Behavioral Analysis</h3>
  <p>Explain how phishing patterns appear in this URL.</p>
</div>

<div class="block">
  <h3>Recommendations</h3>
  <ul>
    <li>Action 1</li>
    <li>Action 2</li>
  </ul>
</div>

<div class="block">
  <h3>Final Verdict</h3>
  <span class="pill {"safe" if prediction==0 else "danger"}">
    {"Proceed with caution" if prediction==0 else "Avoid this URL"}
  </span>
</div>

Make it detailed, structured, and visually clean.
"""

    try:
        response = client.chat.completions.create(
            model="openai/gpt-oss-120b:free",
            messages=[{"role": "user", "content": prompt}],
            
            temperature=0.2
        )

        if response and response.choices:
            content = response.choices[0].message.content
            return content.strip() if content else "<p>No response generated.</p>"
        else:
            return "<p>Empty response from model.</p>"

    except Exception as e:
        return f"<p>LLM Error: {str(e)}</p>"