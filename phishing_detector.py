import streamlit as st
import re

st.set_page_config(page_title="Phishing & Spoofing Detector", page_icon="🛡️")

st.title("🛡️ Phishing URL & Email Header Checker")
st.write("Analyze URLs for risks and email headers for spoofing indicators.")

# Two tabs: one for URLs, one for Email Headers
tab1, tab2 = st.tabs(["URL Checker", "Email Header Checker"])

# --- TAB 1: URL Checker ---
with tab1:
    url = st.text_input("Paste the URL to check here:", placeholder="http://example.com@suspicious-site.com")
    if st.button("Check URL"):
        if url:
            suspicious_signs = []
            if not url.startswith("https://"):
                suspicious_signs.append("Missing HTTPS (insecure connection).")
            if re.search(r"http[s]?://\d+\.\d+\.\d+\.\d+", url):
                suspicious_signs.append("URL contains a direct IP address.")
            if "@" in url:
                suspicious_signs.append("URL contains '@' symbol (may be a redirect trick).")
            if len(url) > 75:
                suspicious_signs.append("URL is very long.")

            if suspicious_signs:
                st.error("⚠️ Warning! This URL looks suspicious:")
                for sign in suspicious_signs:
                    st.write(f"- {sign}")
            else:
                st.success("✅ This URL looks safe preliminarily.")
        else:
            st.warning("Please enter a URL first.")

# --- TAB 2: Email Header Checker ---
with tab2:
    headers = st.text_area(
        "Paste the full email headers here:",
        height=180,
        placeholder="From: support@bank-security.com\nReply-To: verify-account@gmail.com\nAuthentication-Results: spf=fail; dkim=fail"
    )
    if st.button("Check Headers"):
        if headers:
            spoof_indicators = []

            # Extract From and Reply-To email addresses
            from_match = re.search(r"From:\s*(?:.*?[<])?([a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)[>]?", headers, re.IGNORECASE)
            reply_to_match = re.search(r"Reply-To:\s*(?:.*?[<])?([a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)[>]?", headers, re.IGNORECASE)

            if from_match and reply_to_match:
                from_domain = from_match.group(1).split('@')[1]
                reply_to_domain = reply_to_match.group(1).split('@')[1]
                if from_domain.lower() != reply_to_domain.lower():
                    spoof_indicators.append(
                        f"Domain mismatch! 'From' domain ({from_domain}) differs from 'Reply-To' domain ({reply_to_domain})."
                    )

            # Check SPF/DKIM authentication results
            auth_results = re.search(r"Authentication-Results:.*", headers, re.IGNORECASE)
            if auth_results:
                results_text = auth_results.group(0).lower()
                if "spf=fail" in results_text:
                    spoof_indicators.append("SPF check failed.")
                if "dkim=fail" in results_text:
                    spoof_indicators.append("DKIM check failed.")
            else:
                spoof_indicators.append("Authentication results (SPF/DKIM) missing from headers.")

            if spoof_indicators:
                st.error("⚠️ Spoofing indicators detected!")
                for indicator in spoof_indicators:
                    st.write(f"- {indicator}")
            else:
                st.success("✅ No major spoofing indicators found in the visible headers.")
        else:
            st.warning("Please paste email headers first.")