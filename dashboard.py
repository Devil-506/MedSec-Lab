import streamlit as st
from portfolio_ui import intro,evidence_panel
from validation import evaluate as extended_evaluate
import pandas as pd
import secrets
from main import Receiver,sign
st.set_page_config(page_title="MedSec Lab",page_icon="🔐",layout="wide")
st.title("MedSec Lab")
st.caption("DEFENSIVE SECURITY / AUTHENTICATED TELEMETRY")
st.warning("Local synthetic-message demonstration. HMAC provides integrity and authentication, not encryption.")
intro("Authenticated telemetry console","Configure a message → exercise verification → inspect outcomes")
temperature=st.sidebar.slider("Synthetic sensor value",20.0,50.0,36.7,.1)
window=st.sidebar.slider("Timestamp tolerance (s)",10,120,60)
scenario=st.sidebar.selectbox("Inspect message",["Valid","Tampered","Expired","Unknown device","Replay"])
if st.button("Run verification suite",type="primary"):
    key=secrets.token_bytes(32)
    now=1000
    receiver=Receiver({"demo-device":key},window)
    message=sign("demo-device",{"temperature":temperature},key,now)
    cases={"Valid":message,"Tampered":{**message,"payload":{"temperature":temperature+1}},"Expired":sign("demo-device",{},key,now-window-1),"Unknown device":sign("unknown",{},key,now),"Replay":message}
    rows=[]
    for label,msg in cases.items():
        accepted=receiver.verify(msg,now)
        expected=label=="Valid"
        rows.append({"scenario":label,"expected":"Accept" if expected else "Reject","actual":"Accept" if accepted else "Reject","passed":accepted==expected})
    st.session_state["suite"]=(rows,cases)
if "suite" in st.session_state:
    st.header("Results")
    rows,cases=st.session_state["suite"]
    df=pd.DataFrame(rows)
    a,b=st.columns(2)
    a.metric("Checks passed",f"{int(df.passed.sum())}/{len(df)}")
    b.metric("Unexpected outcomes",int((~df.passed).sum()))
    if bool(df.passed.all()):
        st.success("Every expected verification outcome matched.")
    else:
        st.error("Unexpected verification outcome. Inspect the results.")
    st.dataframe(df,hide_index=True,column_config={"passed":st.column_config.CheckboxColumn("Matched")})
    st.subheader("Selected synthetic message")
    selected=df[df.scenario==scenario].iloc[0]
    st.write(f"Expected: {selected.expected} | Actual: {selected.actual}")
    descriptions={"Valid":"Authentic, fresh, first use.","Tampered":"Payload changed after signing.","Expired":"Timestamp outside the acceptance window.","Unknown device":"No registered key for this identity.","Replay":"A previously accepted nonce was submitted again."}
    st.caption(descriptions[scenario])
    st.json(cases[scenario])
    st.caption("The ephemeral signing key is never displayed or stored in a repository.")
    st.download_button("Export verification summary",df.to_csv(index=False),"security_checks.csv","text/csv")

evidence_panel(extended_evaluate)
